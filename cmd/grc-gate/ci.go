package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

const (
	LabelHumanApproved        = "grc-human-approved"
	LabelTestOverrideApproved = "grc-test-override-approved"
)

type CiPullRequestContext struct {
	IsPullRequest        bool     `json:"is_pull_request"`
	PRNumber             int      `json:"pr_number,omitempty"`
	Labels               []string `json:"labels"`
	HumanApproved        bool     `json:"human_approved"`
	TestOverrideApproved bool     `json:"test_override_approved"`
	PRBody               string   `json:"pr_body,omitempty"`
}

func DetectCIContext(explicitEventFile string) (CiPullRequestContext, error) {
	ctx := CiPullRequestContext{Labels: []string{}}
	eventPath := explicitEventFile
	if eventPath == "" {
		eventPath = os.Getenv("GITHUB_EVENT_PATH")
	}
	if eventPath == "" {
		return ctx, nil
	}
	info, err := os.Stat(eventPath)
	if err != nil || info.IsDir() {
		return ctx, nil
	}

	raw, err := os.ReadFile(eventPath)
	if err != nil {
		return ctx, fmt.Errorf("failed to read CI event payload '%s': %w", eventPath, err)
	}
	var payload struct {
		PullRequest *struct {
			Number int    `json:"number"`
			Body   string `json:"body"`
			Labels []struct {
				Name string `json:"name"`
			} `json:"labels"`
		} `json:"pull_request"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return ctx, fmt.Errorf("invalid JSON in CI event payload '%s': %w", eventPath, err)
	}
	if payload.PullRequest == nil {
		return ctx, nil
	}

	labelSet := make(map[string]struct{})
	for _, l := range payload.PullRequest.Labels {
		name := strings.TrimSpace(l.Name)
		if name != "" {
			labelSet[name] = struct{}{}
		}
	}
	labels := make([]string, 0, len(labelSet))
	for name := range labelSet {
		labels = append(labels, name)
	}
	sort.Strings(labels)

	_, humanOK := labelSet[LabelHumanApproved]
	_, overrideOK := labelSet[LabelTestOverrideApproved]

	return CiPullRequestContext{
		IsPullRequest:        true,
		PRNumber:             payload.PullRequest.Number,
		Labels:               labels,
		HumanApproved:        humanOK,
		TestOverrideApproved: overrideOK,
		PRBody:               payload.PullRequest.Body,
	}, nil
}
