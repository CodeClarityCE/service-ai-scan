package model

import (
	"encoding/json"
	"strconv"
	"strings"
)

// errorDetailMax is how many characters of an endpoint's error message are kept for logs.
const errorDetailMax = 200

// ErrorDetail cuts an endpoint's error answer to its status and the first 200 characters of its message.
func ErrorDetail(status int, body []byte) string {
	msg := strings.TrimSpace(string(body))
	var wrapped struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &wrapped) == nil && len(wrapped.Error) > 0 {
		var text string
		var obj struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(wrapped.Error, &text) == nil {
			msg = text
		} else if json.Unmarshal(wrapped.Error, &obj) == nil {
			msg = obj.Message
		}
	}
	out := "HTTP " + strconv.Itoa(status)
	if msg = strings.TrimSpace(msg); msg == "" {
		return out
	}
	if r := []rune(msg); len(r) > errorDetailMax {
		msg = string(r[:errorDetailMax])
	}
	return out + ": " + msg
}
