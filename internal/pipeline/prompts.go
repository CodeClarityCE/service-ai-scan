package pipeline

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
)

//go:embed prompts/*.md
var promptFiles embed.FS

// Prompt is one template, pinned by the sha256 of its text.
type Prompt struct {
	Name   string `json:"-"`
	Text   string `json:"-"`
	SHA256 string `json:"sha256"`
}

// Prompts holds every template a scan uses, by name.
type Prompts map[string]Prompt

// promptNames are the templates every scan needs.
var promptNames = []string{"system", "recon", "triage", "probe", "verifier", "merge"}

// DefaultPrompts are the templates built into the service.
func DefaultPrompts() Prompts {
	p := Prompts{}
	for _, name := range promptNames {
		b, err := promptFiles.ReadFile("prompts/" + name + ".md")
		if err != nil {
			panic(err)
		}
		p[name] = NewPrompt(name, string(b))
	}
	return p
}

// NewPrompt pins a template's text.
func NewPrompt(name, text string) Prompt {
	h := sha256.Sum256([]byte(text))
	return Prompt{Name: name, Text: text, SHA256: hex.EncodeToString(h[:])}
}

// Hashes lists each template's sha256, for the record header.
func (p Prompts) Hashes() map[string]string {
	out := map[string]string{}
	for name, t := range p {
		out[name] = t.SHA256
	}
	return out
}

var placeholder = regexp.MustCompile(`\{\{(\w+)\}\}`)

// Render fills {{name}}; a name the template uses but vars lacks is an error.
func (p Prompt) Render(vars map[string]string) (string, error) {
	var missing []string
	out := placeholder.ReplaceAllStringFunc(p.Text, func(m string) string {
		name := m[2 : len(m)-2]
		v, ok := vars[name]
		if !ok {
			missing = append(missing, name)
		}
		return v
	})
	if len(missing) > 0 {
		sort.Strings(missing)
		return "", fmt.Errorf("prompt %s uses %v, which were not given", p.Name, missing)
	}
	return out, nil
}
