package collect

import "regexp"

const removed = "[removed]"

var secrets = []*regexp.Regexp{
	// password=x, --api-key=x, "token": "x"
	regexp.MustCompile(`(?i)([\w.-]*(?:passw(?:or)?d|passphrase|secret|token|credential|api[_-]?key|access[_-]?key|private[_-]?key|auth)[\w.-]*["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&"']+)`),
	// --password x
	regexp.MustCompile(`(?i)(--?[\w-]*(?:passw(?:or)?d|passphrase|secret|token|credential|api-?key|access-?key|private-?key)[\w-]*\s+)("[^"]*"|'[^']*'|[^\s-][^\s]*)`),
	// scheme://user:x@host
	regexp.MustCompile(`(\w+://[^/\s:@]*:)([^/\s@]+)(@)`),
}

// spaced is a name that says it holds a secret, then a space and its value. Settings files are
// often written like that: fastcgi_param DB_PASSWORD x or proxy_set_header Authorization "Basic x".
var spaced = regexp.MustCompile(`(?i)([\w.$-]*(?:passw(?:or)?d|passphrase|secret|token|credential|cookie|api[_-]?key|access[_-]?key|private[_-]?key|auth)[\w.-]*["']?\s+)([^\s=:].*)$`)

// redactSetting is redact for a line of a settings file. It removes the rest of the line after such
// a name, because a value can have spaces in it. One that's a variable, such as $http_authorization,
// says nothing secret and stays.
func redactSetting(line string) string {
	line = redact(line)
	m := spaced.FindStringSubmatchIndex(line)
	if m == nil || variable.MatchString(line[m[4]:]) {
		return line
	}
	return line[:m[4]] + removed
}

var variable = regexp.MustCompile(`^["']?\$\w+["']?;?$`)

// Redact is redact for text that comes from elsewhere, such as from an older smm.
func Redact(s string) string { return redact(s) }

// redact takes passwords, tokens and keys out of text. Nothing is sent anywhere before this.
func redact(s string) string {
	for _, re := range secrets {
		s = re.ReplaceAllString(s, "${1}"+removed+"${3}")
	}
	return s
}
