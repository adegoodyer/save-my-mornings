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

// redact takes passwords, tokens and keys out of text. Nothing is sent anywhere before this.
func redact(s string) string {
	for _, re := range secrets {
		s = re.ReplaceAllString(s, "${1}"+removed+"${3}")
	}
	return s
}
