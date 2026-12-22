// Reads each token with golang-jwt/jwt v5 into MapClaims (default options, HS256 only).
// Prints each claim as '<Go type> <%v>'.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"unicode/utf16"

	"github.com/golang-jwt/jwt/v5"
)

var key = []byte("provenjwt semantic pilot key 001")

func esc(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(s)
	var out strings.Builder
	for _, r := range strings.TrimSpace(b.String()) {
		if r < 0x7f {
			out.WriteRune(r)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&out, "\\u%04x", u)
		}
	}
	return out.String()
}

func show(v any) string {
	if s, ok := v.(string); ok {
		return "string " + esc(s)
	}
	return fmt.Sprintf("%T %v", v, v)
}

func main() {
	var tokens map[string]string
	raw, _ := os.ReadFile("/s/tokens.json")
	if err := json.Unmarshal(raw, &tokens); err != nil {
		panic(err)
	}
	res := map[string]any{}
	for name, t := range tokens {
		tok, err := jwt.Parse(t, func(*jwt.Token) (any, error) { return key, nil }, jwt.WithValidMethods([]string{"HS256"}))
		if err != nil {
			res[name] = "reject: " + err.Error()
			continue
		}
		c := tok.Claims.(jwt.MapClaims)
		m := map[string]string{}
		for _, k := range []string{"role", "uid", "exp"} {
			if v, ok := c[k]; ok {
				m[k] = show(v)
			} else {
				m[k] = "-"
			}
		}
		res[name] = m
	}
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}
