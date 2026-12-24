package access

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// plainCallbackHost is the only host a sign-in return address is registered
// for: letters, digits, hyphens and dots, with an optional port. The address
// goes onto the one access-proxy client of the installation.
var plainCallbackHost = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.?(:[0-9]{1,5})?$`)

var errCallbackHost = errors.New("not a plain host name")

// callbackNotRegistered is what a publish answer adds when the address was not
// put on the client.
const callbackNotRegistered = " The sign-in return address was not registered on the access-proxy client, " +
	"so nobody can sign in on this host until it is."

// publicHostSyntaxRefusal is why a publish cannot take host as its public
// host, or "" when it is one a sign-in return address is registered for.
func publicHostSyntaxRefusal(host string) string {
	if plainCallbackHost.MatchString(host) {
		return ""
	}
	wrong := "it holds characters a host name does not have"
	switch {
	case strings.ContainsAny(host, " \t\r\n"):
		wrong = "it holds a space"
	case strings.Contains(host, "@"):
		wrong = "it names a user"
	case strings.Contains(host, "?"):
		wrong = "it holds a query"
	case strings.Contains(host, "#"):
		wrong = "it holds a fragment"
	case strings.Contains(host, "/"):
		wrong = "it holds a path"
	}
	return fmt.Sprintf("public host: %q is not a host name: %s; give a host name such as app.example.com, "+
		"with an optional port", host, wrong)
}

// callbackAddressList is the JSON list holding host's sign-in return address.
func callbackAddressList(host string) (string, error) {
	if !plainCallbackHost.MatchString(host) {
		return "", fmt.Errorf("sign-in return address: %w", errCallbackHost)
	}
	list, err := json.Marshal([]string{"https://" + host + "/access/.auth/callback"})
	return string(list), err
}
