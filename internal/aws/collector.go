// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
)

// EdgeType is a normalized relationship between two resources. It mirrors the
// core graph's edge vocabulary so the engine can rebuild edges without the
// plugin importing any core graph package.
type EdgeType string

const (
	EdgeTypeAttachedTo EdgeType = "AttachedTo"
	EdgeTypeSecuredBy  EdgeType = "SecuredBy"
	EdgeTypeContains   EdgeType = "Contains"
	EdgeTypeRuns       EdgeType = "Runs"
	EdgeTypeFlowsTo    EdgeType = "FlowsTo"
	EdgeTypeGrants     EdgeType = "Grants"
	EdgeTypeUses       EdgeType = "Uses"
	EdgeTypeUnknown    EdgeType = "Unknown"
)

// Node is a normalized resource discovered by a scanner. It carries only a
// string CRN, generic properties, and an estimated monthly cost — no AWS types.
type Node struct {
	CRN        string
	Properties map[string]interface{}
	Cost       float64
}

// Edge links two normalized nodes by CRN with a relationship type.
type Edge struct {
	Source string
	Target string
	Type   EdgeType
}

// CollectorStatus records the isolated execution outcome of one AWS service scanner
// in one region (or global scope), so one broken/denied/changed AWS API never
// aborts or corrupts any other collector.
type CollectorStatus struct {
	Name       string        `json:"name"`
	Service    string        `json:"service"`
	Region     string        `json:"region"`
	Status     string        `json:"status"` // "ok", "denied", "unsupported", "timeout", "error", "panicked"
	Error      string        `json:"error,omitempty"`
	NodesAdded int           `json:"nodes_added"`
	Duration   time.Duration `json:"duration_ms"`
}

// Collector accumulates normalized nodes, edges, findings, and fault-isolation
// diagnostics during a scan and converts them to the plugin SDK's wire types.
type Collector struct {
	mu          sync.Mutex
	accountID   string
	nodes       []*Node
	edges       []*Edge
	findings    []*pb.Finding
	byCRN       map[string]*Node
	edgeSet     map[string]bool
	findingKeys map[string]bool
	diagnostics []CollectorStatus
}

// NewCollector returns an empty thread-safe collector.
func NewCollector() *Collector {
	return &Collector{
		accountID:   "current",
		byCRN:       make(map[string]*Node),
		edgeSet:     make(map[string]bool),
		findingKeys: make(map[string]bool),
	}
}

// SetAccountID stores the resolved AWS Account ID from sts:GetCallerIdentity.
func (c *Collector) SetAccountID(id string) {
	if id == "" {
		return
	}
	c.mu.Lock()
	c.accountID = id
	c.mu.Unlock()
}

// AccountID returns the resolved AWS Account ID (or "current" before STS lookup).
func (c *Collector) AccountID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.accountID == "" {
		return "current"
	}
	return c.accountID
}

func (c *Collector) normalizeCRNLocked(raw string) string {
	if c.accountID == "" || c.accountID == "current" {
		return raw
	}
	return strings.Replace(raw, ":current:", ":"+c.accountID+":", 1)
}

// AddNode records a node with generic properties.
func (c *Collector) AddNode(crn string, props map[string]interface{}) {
	c.AddTypedNode(crn, props, nil)
}

// AddNodeWithCost records a node with generic properties and an estimated monthly USD cost.
func (c *Collector) AddNodeWithCost(crn string, cost float64, props map[string]interface{}) {
	if props == nil {
		props = map[string]interface{}{}
	}
	if cost > 0 {
		props["monthly_cost_usd"] = cost
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	crn = c.normalizeCRNLocked(crn)
	if n, ok := c.byCRN[crn]; ok {
		for k, v := range props {
			n.Properties[k] = v
		}
		if cost > n.Cost {
			n.Cost = cost
		}
		return
	}
	n := &Node{CRN: crn, Properties: props, Cost: cost}
	c.nodes = append(c.nodes, n)
	c.byCRN[crn] = n
}

// AddTypedNode records a node. typedData is accepted for API compatibility with
// the legacy scanner surface but is ignored: nodes are always normalized.
func (c *Collector) AddTypedNode(crn string, props map[string]interface{}, _ interface{}) {
	if props == nil {
		props = map[string]interface{}{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	crn = c.normalizeCRNLocked(crn)
	if n, ok := c.byCRN[crn]; ok {
		for k, v := range props {
			n.Properties[k] = v
		}
		return
	}
	n := &Node{CRN: crn, Properties: props}
	c.nodes = append(c.nodes, n)
	c.byCRN[crn] = n
}

// GetNode returns the node for a CRN, or nil if it has not been scanned.
func (c *Collector) GetNode(crn string) *Node {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.byCRN[c.normalizeCRNLocked(crn)]
}

// SetNodeCost updates a node's monthly USD cost estimate if it exists.
func (c *Collector) SetNodeCost(crn string, cost float64) {
	if cost <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if n, ok := c.byCRN[c.normalizeCRNLocked(crn)]; ok {
		n.Cost = cost
		if n.Properties == nil {
			n.Properties = map[string]interface{}{}
		}
		n.Properties["monthly_cost_usd"] = cost
	}
}

// UpdateNode merges late-arriving metrics into an existing node. Scanners use
// it instead of mutating a node's property map directly.
func (c *Collector) UpdateNode(crn string, updates map[string]interface{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n, ok := c.byCRN[c.normalizeCRNLocked(crn)]; ok {
		if n.Properties == nil {
			n.Properties = map[string]interface{}{}
		}
		for k, v := range updates {
			n.Properties[k] = v
		}
	}
}

// AddFinding records a deduplicated waste, FinOps, or security finding.
func (c *Collector) AddFinding(f *pb.Finding) {
	if f == nil || f.Crn == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	f.Crn = c.normalizeCRNLocked(f.Crn)
	key := f.Crn + "|" + f.Reason
	if c.findingKeys[key] {
		return
	}
	c.findingKeys[key] = true
	c.findings = append(c.findings, f)
	if f.IsWaste {
		if n, ok := c.byCRN[f.Crn]; ok {
			if n.Properties == nil {
				n.Properties = map[string]interface{}{}
			}
			n.Properties["is_waste"] = true
			if n.Properties["waste_reason"] == nil {
				n.Properties["waste_reason"] = f.Reason
			}
		}
	}
}

// RecordCollectorStatus stores the isolated outcome of one service collector.
func (c *Collector) RecordCollectorStatus(st CollectorStatus) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.diagnostics = append(c.diagnostics, st)
}

// Diagnostics returns a sorted snapshot of all collector outcomes.
func (c *Collector) Diagnostics() []CollectorStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]CollectorStatus, len(c.diagnostics))
	copy(out, c.diagnostics)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Region != out[j].Region {
			return out[i].Region < out[j].Region
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// NodeCount returns the current number of collected nodes.
func (c *Collector) NodeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.nodes)
}

// Stats reports the number of collected nodes and edges.
func (c *Collector) Stats() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.nodes), len(c.edges)
}

// AddEdge records an edge with an Unknown relationship (dependency).
func (c *Collector) AddEdge(src, dst string) {
	c.AddTypedEdge(src, dst, EdgeTypeUnknown, 1)
}

// AddTypedEdge records a deduplicated edge with an explicit relationship type.
func (c *Collector) AddTypedEdge(src, dst string, t EdgeType, _ int) {
	if src == "" || dst == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	src = c.normalizeCRNLocked(src)
	dst = c.normalizeCRNLocked(dst)
	key := src + "|" + dst + "|" + string(t)
	if c.edgeSet[key] {
		return
	}
	c.edgeSet[key] = true
	c.edges = append(c.edges, &Edge{Source: src, Target: dst, Type: t})
}

// Nodes converts the collected nodes to SDK wire nodes.
func (c *Collector) Nodes() []*pb.Node {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*pb.Node, 0, len(c.nodes))
	for _, n := range c.nodes {
		props, _ := json.Marshal(n.Properties)
		out = append(out, &pb.Node{Crn: n.CRN, Properties: props, Cost: n.Cost})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Crn < out[j].Crn })
	return out
}

// Edges converts the collected edges to SDK wire edges.
func (c *Collector) Edges() []*pb.Edge {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*pb.Edge, 0, len(c.edges))
	for _, e := range c.edges {
		out = append(out, &pb.Edge{SourceCrn: e.Source, TargetCrn: e.Target, Relation: string(e.Type)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SourceCrn != out[j].SourceCrn {
			return out[i].SourceCrn < out[j].SourceCrn
		}
		if out[i].TargetCrn != out[j].TargetCrn {
			return out[i].TargetCrn < out[j].TargetCrn
		}
		return out[i].Relation < out[j].Relation
	})
	return out
}

// Findings returns all collected provider findings in deterministic order.
func (c *Collector) Findings() []*pb.Finding {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*pb.Finding, len(c.findings))
	copy(out, c.findings)
	sort.Slice(out, func(i, j int) bool {
		if out[i].ProjectedSavingsUsd != out[j].ProjectedSavingsUsd {
			return out[i].ProjectedSavingsUsd > out[j].ProjectedSavingsUsd
		}
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].Crn < out[j].Crn
	})
	return out
}
