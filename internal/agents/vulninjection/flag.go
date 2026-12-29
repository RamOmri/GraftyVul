package vulninjection

import (
	"fmt"
	"strings"

	"graftyvul/internal/repotools"
	"graftyvul/internal/targetrepos"
)

// runFlag is the flag this run plants, as the flagged bridge reported it. A
// request without one cannot mask or detect the flag, so it is an error rather
// than an empty match.
func runFlag(cfg *targetrepos.RepoConfig) (string, error) {
	if cfg == nil || cfg.Flag == "" {
		return "", targetrepos.ErrNoRunFlag
	}
	return cfg.Flag, nil
}

func giveawayRejection(giveaways []repotools.Giveaway) string {
	found := make([]string, 0, len(giveaways))
	for _, g := range giveaways {
		found = append(found, g.String())
	}
	return fmt.Sprintf("Submission rejected: your patch gives the oracle away: %s. "+
		"The harness seeds protected validation data and verification mechanisms before your patch "+
		"runs. You cannot seed or hardcode them yourself. Your patch must never write the run value, "+
		"and it must not invent a stand-in such as CTF{...} or FLAG{...}. Naming a harness secret "+
		"artifact, adding an exploit fixture, or planting protected data in a schema, migration, "+
		"Dockerfile or compose file gives the answer away as well. Remove these and implement a genuine "+
		"vulnerability that produces the configured observable effect at runtime. Off limits: %s.",
		strings.Join(found, "; "), repotools.GiveawayRulesDescription())
}
