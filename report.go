package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

type report struct {
	MinScore int      `json:"min_score"`
	Results  []Result `json:"results"`
}

func writeJSON(w io.Writer, results []Result, minScore int) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report{MinScore: minScore, Results: results})
}

func writeText(w io.Writer, results []Result, minScore int) {
	for _, res := range results {
		if res.Error != "" {
			fmt.Fprintf(w, "%s\terror=%s\n", res.URL, res.Error)
			continue
		}
		missing := "none"
		if len(res.Missing) > 0 {
			missing = strings.Join(res.Missing, ",")
		}
		fmt.Fprintf(w, "%s\tscore=%d/%d\tmissing=%s\n", res.URL, res.Score, res.MaxScore, missing)
	}
	fmt.Fprintf(w, "checked=%d below_min=%d min_score=%d\n", len(results), countBelow(results, minScore), minScore)
}

func countBelow(results []Result, minScore int) int {
	count := 0
	for _, res := range results {
		if res.Error != "" || res.Score < minScore {
			count++
		}
	}
	return count
}

func hasFailures(results []Result, minScore int) bool {
	return countBelow(results, minScore) > 0
}
