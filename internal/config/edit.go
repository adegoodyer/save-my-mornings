package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"
)

// Set changes a setting in a profile or, with no profile, in the defaults. An empty value
// takes it out.
func Set(file, profile, key, value string) error {
	s, err := Find(key)
	if err != nil {
		return err
	}
	if value != "" {
		if err := s.Check(value); err != nil {
			return err
		}
	}
	group, name, _ := strings.Cut(key, ".")
	return edit(file, func(root *yaml.Node) error {
		at := child(root, "defaults", yaml.MappingNode)
		if profile != "" {
			if at, err = existing(root, profile); err != nil {
				return err
			}
		}
		g := child(at, group, yaml.MappingNode)
		if value == "" {
			remove(g, name)
			if len(g.Content) == 0 {
				remove(at, group)
			}
			return nil
		}
		v := child(g, name, yaml.ScalarNode)
		*v = yaml.Node{Kind: yaml.ScalarNode, Value: value, LineComment: v.LineComment}
		return nil
	})
}

// existing finds a profile that exists.
func existing(root *yaml.Node, profile string) (*yaml.Node, error) {
	profiles := child(root, "profiles", yaml.MappingNode)
	for i := 0; i+1 < len(profiles.Content); i += 2 {
		if profiles.Content[i].Value == profile {
			return child(profiles, profile, yaml.MappingNode), nil
		}
	}
	return nil, fmt.Errorf("there's no profile %q", profile)
}

// Add puts systems in a profile, making the profile if it's new.
func Add(file, profile string, systems ...System) error {
	if !profileName.MatchString(profile) {
		return fmt.Errorf("%q can't be a profile's name. Use letters, numbers, dots and dashes", profile)
	}
	return edit(file, func(root *yaml.Node) error {
		p := child(child(root, "profiles", yaml.MappingNode), profile, yaml.MappingNode)
		list := child(p, "systems", yaml.SequenceNode)
		for _, s := range systems {
			if err := s.valid(); err != nil {
				return err
			}
			n := &yaml.Node{Kind: yaml.MappingNode, Style: yaml.FlowStyle}
			for _, kv := range [][2]string{{"name", s.Name}, {"cluster", s.Cluster}, {"machine", s.Machine}, {"repo", s.Repo}, {"image", s.Image}} {
				if kv[1] != "" {
					child(n, kv[0], yaml.ScalarNode).SetString(kv[1])
				}
			}
			list.Content = append(list.Content, n)
		}
		return nil
	})
}

// Remove takes a system out of a profile.
func Remove(file, profile, name string) error {
	return edit(file, func(root *yaml.Node) error {
		p, err := existing(root, profile)
		if err != nil {
			return err
		}
		list := child(p, "systems", yaml.SequenceNode)
		before := len(list.Content)
		list.Content = slices.DeleteFunc(list.Content, func(n *yaml.Node) bool {
			var s System
			return n.Decode(&s) == nil && s.Name == name
		})
		if len(list.Content) == before {
			return fmt.Errorf("profile %s has no system called %s", profile, name)
		}
		return nil
	})
}

// Follow adds sources to a profile. One that's there already is replaced.
func Follow(file, profile string, sources ...Source) error {
	return edit(file, func(root *yaml.Node) error {
		p, err := existing(root, profile)
		if err != nil {
			return err
		}
		list := child(p, "sources", yaml.SequenceNode)
		for _, s := range sources {
			if err := s.valid(); err != nil {
				return err
			}
			n := &yaml.Node{Kind: yaml.MappingNode, Style: yaml.FlowStyle}
			child(n, "github", yaml.ScalarNode).SetString(s.GitHub)
			if len(s.For) > 0 {
				names := child(n, "for", yaml.SequenceNode)
				names.Style = yaml.FlowStyle
				for _, f := range s.For {
					v := &yaml.Node{}
					v.SetString(f)
					names.Content = append(names.Content, v)
				}
			}
			if s.Off {
				*child(n, "off", yaml.ScalarNode) = yaml.Node{Kind: yaml.ScalarNode, Value: "true"}
			}
			if i := sourceAt(list, s.GitHub); i >= 0 {
				n.HeadComment, n.LineComment = list.Content[i].HeadComment, list.Content[i].LineComment
				list.Content[i] = n
			} else {
				list.Content = append(list.Content, n)
			}
		}
		return nil
	})
}

// Unfollow takes a source out of a profile.
func Unfollow(file, profile, repo string) error {
	return edit(file, func(root *yaml.Node) error {
		p, err := existing(root, profile)
		if err != nil {
			return err
		}
		list := child(p, "sources", yaml.SequenceNode)
		i := sourceAt(list, repo)
		if i < 0 {
			return fmt.Errorf("profile %s doesn't follow %s", profile, repo)
		}
		list.Content = slices.Delete(list.Content, i, i+1)
		if len(list.Content) == 0 {
			remove(p, "sources")
		}
		return nil
	})
}

func sourceAt(list *yaml.Node, repo string) int {
	return slices.IndexFunc(list.Content, func(n *yaml.Node) bool {
		var s Source
		return n.Decode(&s) == nil && strings.EqualFold(s.GitHub, repo)
	})
}

// edit changes the file in place, with its comments kept. A change that would leave it broken
// isn't written.
func edit(file string, change func(root *yaml.Node) error) error {
	var doc yaml.Node
	b, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(bytes.TrimSpace(b)) > 0 {
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}
	if len(doc.Content) == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}, HeadComment: doc.HeadComment}
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("%s isn't a settings file", file)
	}
	if err := change(doc.Content[0]); err != nil {
		return err
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(&doc), enc.Close()); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	// a link into somebody's dotfiles stays a link
	if real, err := filepath.EvalSymlinks(file); err == nil {
		file = real
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), ".config-*.yaml")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(out.Bytes())
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	f, err := Read(tmp.Name())
	if err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(f.Profiles)) {
		if _, err := f.profile(name); err != nil {
			return err
		}
	}
	return os.Rename(tmp.Name(), file)
}

// child gives what's under a key and makes it if it isn't there.
func child(parent *yaml.Node, key string, kind yaml.Kind) *yaml.Node {
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Value == key {
			n := parent.Content[i+1]
			if n.Kind != kind && (n.Kind == 0 || n.Tag == "!!null") {
				*n = yaml.Node{Kind: kind, HeadComment: n.HeadComment, LineComment: n.LineComment}
			}
			return n
		}
	}
	n := &yaml.Node{Kind: kind}
	parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: key}, n)
	return n
}

func remove(parent *yaml.Node, key string) {
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Value == key {
			parent.Content = slices.Delete(parent.Content, i, i+2)
			return
		}
	}
}
