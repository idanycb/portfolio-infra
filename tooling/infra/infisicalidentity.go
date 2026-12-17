package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
)

// ESO's machine identity is never typed in by the operator. The cluster already
// names it once cluster-bootstrap ran; before that it is a member of the store's
// Infisical project, found with the logged-in user's token and confirmed here.

type machineIdentity struct {
	ID, Name string
	Roles    []string
}

func (m machineIdentity) String() string {
	return fmt.Sprintf("%s (%s), roles: %s", m.Name, m.ID, or(strings.Join(m.Roles, ", "), "none"))
}

// boundIdentityID reads the identity ID that Secret external-secrets/infisical-auth already holds.
// A variable so tests need no cluster.
var boundIdentityID = func() (string, bool) {
	out, err := kube("-n", esoNamespace, "get", "secret", infisicalAuthSecret, "-o", "jsonpath={.data.identityId}")
	if err != nil {
		return "", false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	id := strings.TrimSpace(string(b))
	return id, err == nil && id != ""
}

// pickInput is where the operator types the number of the identity to use.
var pickInput io.Reader = os.Stdin

func (i *infisical) projectID(slug string) (string, error) {
	var res struct {
		ID string `json:"id"`
	}
	if err := i.do("looking up project "+slug, http.MethodGet, "/api/v2/workspace/"+url.PathEscape(slug), nil, &res); err != nil {
		return "", err
	}
	if res.ID == "" {
		return "", fmt.Errorf("infisical: project %s has no ID in the answer", slug)
	}
	return res.ID, nil
}

// projectIdentities lists the machine identities that are members of the project, by name.
func (i *infisical) projectIdentities(slug string) ([]machineIdentity, error) {
	id, err := i.projectID(slug)
	if err != nil {
		return nil, err
	}
	var res struct {
		Memberships []struct {
			Identity struct{ ID, Name string } `json:"identity"`
			Roles    []struct{ Role string }   `json:"roles"`
		} `json:"identityMemberships"`
	}
	if err := i.do("listing the machine identities of project "+slug, http.MethodGet, "/api/v2/workspace/"+url.PathEscape(id)+"/identity-memberships", nil, &res); err != nil {
		return nil, err
	}
	var out []machineIdentity
	for _, m := range res.Memberships {
		mi := machineIdentity{ID: m.Identity.ID, Name: m.Identity.Name}
		for _, r := range m.Roles {
			mi.Roles = append(mi.Roles, r.Role)
		}
		out = append(out, mi)
	}
	slices.SortFunc(out, func(a, b machineIdentity) int { return strings.Compare(a.Name+a.ID, b.Name+b.ID) })
	return out, nil
}

// resolveIdentity returns ESO's machine identity. The one the cluster already holds wins, with no prompt.
// Only with choose set (cluster-bootstrap, cluster-keys) does it go on to the project's identities and
// ask; the read-only commands stop with an error instead.
func resolveIdentity(inf *infisical, project string, o opts, choose bool) (id, name string, err error) {
	if id, ok := boundIdentityID(); ok {
		name = "name unknown"
		if members, err := inf.projectIdentities(project); err == nil {
			for _, m := range members {
				if m.ID == id {
					name = m.Name
				}
			}
		}
		logf("Using machine identity %s (%s), already bound in the cluster", name, id)
		return id, name, nil
	}
	if !choose {
		return "", "", fmt.Errorf("the cluster has no bound machine identity (Secret %s/%s has no identityId). Run infra cluster-bootstrap first", esoNamespace, infisicalAuthSecret)
	}
	members, err := inf.projectIdentities(project)
	if err != nil {
		return "", "", err
	}
	switch len(members) {
	case 0:
		return "", "", fmt.Errorf("project %s has no machine identity. In Infisical open the project > Access Control > Machine Identities, create one with the Viewer role, then run this again", project)
	case 1:
		m := members[0]
		fmt.Fprintf(os.Stderr, "Machine identity in project %s: %s\n", project, m)
		if err := confirm("yes", fmt.Sprintf("Use %s for ESO?", m.Name), o.yes); err != nil {
			return "", "", err
		}
		return m.ID, m.Name, nil
	}
	lines := make([]string, len(members))
	for n, m := range members {
		lines[n] = fmt.Sprintf("  %d) %s", n+1, m)
	}
	if !stdinIsTerminal() {
		return "", "", fmt.Errorf("project %s has %d machine identities and there is no terminal to choose on. Run this again on a terminal:\n%s", project, len(members), strings.Join(lines, "\n"))
	}
	fmt.Fprintf(os.Stderr, "Machine identities in project %s:\n%s\n", project, strings.Join(lines, "\n"))
	fmt.Fprintf(os.Stderr, "%sWhich one is ESO's?%s Type its number (1-%d): ", cBold, cReset, len(members))
	reply, _ := bufio.NewReader(pickInput).ReadString('\n')
	n, convErr := strconv.Atoi(strings.TrimSpace(reply))
	if convErr != nil || n < 1 || n > len(members) {
		return "", "", errors.New("aborted: not a number from the list")
	}
	return members[n-1].ID, members[n-1].Name, nil
}
