package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/adegoodyer/save-my-mornings/internal/config"
)

// login is what smm login keeps for one profile: the server it reads from and the API's token.
type login struct {
	Server string `json:"server"`
	Token  string `json:"token"`
	// Contexts are the kubectl contexts that reach the clusters whose collectors report to it, by their
	// names there. They're only kept here, as they say how somebody gets in.
	Contexts map[string]string `json:"contexts,omitempty"`
}

func loginFile(profile string) (string, error) {
	dir := os.Getenv("SMM_LOGIN_DIR")
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(base, "smm", "login")
	}
	return filepath.Join(dir, profile+".json"), nil
}

// profileName is the profile that a command would use, without needing a settings file.
func profileName(profile string) (string, error) {
	path, err := config.Path()
	if err != nil {
		return "", err
	}
	p, err := config.Load(path, profile)
	if err != nil {
		return "", err
	}
	return p.Name, nil
}

// loggedIn gives the server that a profile reads from, if smm login was used for it.
func loggedIn(profile string) (remote, bool, error) {
	name, err := profileName(profile)
	if err != nil {
		return remote{}, false, err
	}
	file, err := loginFile(name)
	if err != nil {
		return remote{}, false, err
	}
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return remote{}, false, nil
	} else if err != nil {
		return remote{}, false, err
	}
	var l login
	if err := json.Unmarshal(b, &l); err != nil || l.Server == "" || l.Token == "" {
		return remote{}, false, fmt.Errorf("%s isn't what smm login wrote. To start again: smm logout", file)
	}
	if err := checkServer(l.Server); err != nil {
		return remote{}, false, err
	}
	return remote{server: l.Server, token: l.Token, client: &http.Client{Timeout: time.Minute}}, true, nil
}

// readSecret reads a line without showing it when somebody is typing. When it's piped in, it's read as it comes.
func readSecret(app *App, prompt string) (string, error) {
	if f, ok := app.In.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(app.Err, prompt)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(app.Err)
		return strings.TrimSpace(string(b)), err
	}
	line, err := bufio.NewReader(app.In).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no token was given. Type it when asked or give it with --token-file")
	}
	return strings.TrimSpace(line), nil
}

func newLogin(app *App) *cobra.Command {
	var profile, tokenFile string
	cmd := &cobra.Command{
		Use:   "login <server>",
		Short: "Read a profile's results from a server",
		Long: `Make a profile read from an smm server instead of checking from this machine. smm status, history,
explain, mute and unmute then show and change what the server knows about the machines its
collectors report on. smm check says that the server does the checking.

It asks for the server's API token without showing it and checks it before saving it, in a file
that only you can read. Each profile logs in separately, so one can stay local while another
reads from a server. The smm server commands use the login too.

To go back to checking from this machine: smm logout`,
		Example: `  smm login https://smm.example.com -p server
  smm login https://smm.example.com --token-file token.txt`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			server := strings.TrimSuffix(args[0], "/")
			if err := checkServer(server); err != nil {
				return err
			}
			name, err := profileName(profile)
			if err != nil {
				return err
			}
			var token string
			if tokenFile != "" {
				b, err := os.ReadFile(tokenFile)
				if err != nil {
					return fmt.Errorf("--token-file: %w", err)
				}
				token = strings.TrimSpace(string(b))
			} else if token, err = readSecret(app, "The server's API token: "); err != nil {
				return err
			}
			if token == "" {
				return errors.New("no token was given")
			}
			r := remote{server: server, token: token, client: &http.Client{Timeout: time.Minute}}
			if err := r.do(cmd.Context(), http.MethodGet, "/api/v1/collectors", nil, nil); err != nil {
				return fmt.Errorf("the server refused the token: %w", err)
			}
			file, err := loginFile(name)
			if err != nil {
				return err
			}
			l := login{Server: server, Token: token}
			if was, _, err := savedLogin(profile); err == nil && was.Server == server {
				l.Contexts = was.Contexts // with a new token, the clusters are still the same
			}
			if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
				return err
			}
			if err := l.save(file); err != nil {
				return err
			}
			fmt.Fprintf(app.Out, "Logged in to %s. The %s profile now reads from it: smm status -p %s\n", server, name, name)
			return nil
		},
	}
	cmd.Flags().StringVarP(&profile, "profile", "p", "", "which profile in your settings file")
	cmd.Flags().StringVar(&tokenFile, "token-file", "", "a file with the server's API token, instead of typing it")
	return cmd
}

func newLogout(app *App) *cobra.Command {
	var profile string
	cmd := &cobra.Command{
		Use:   "logout",
		Short: "Make a profile check from this machine again",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			name, err := profileName(profile)
			if err != nil {
				return err
			}
			file, err := loginFile(name)
			if err != nil {
				return err
			}
			if err := os.Remove(file); errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("the %s profile isn't logged in to a server", name)
			} else if err != nil {
				return err
			}
			fmt.Fprintf(app.Out, "Logged out. The %s profile checks from this machine again: smm check -p %s\n", name, name)
			return nil
		},
	}
	cmd.Flags().StringVarP(&profile, "profile", "p", "", "which profile in your settings file")
	return cmd
}
