// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"encoding/json"
	"testing"
)

func props(t *testing.T, raw []byte) map[string]interface{} {
	t.Helper()
	out := map[string]interface{}{}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("properties: %v", err)
	}
	return out
}

func TestCollectorMergesUpdatesAndSortsDeterministically(t *testing.T) {
	c := NewCollector()
	c.AddNode("crn:b", map[string]interface{}{"x": float64(1)})
	c.AddNode("crn:a", map[string]interface{}{"y": float64(2)})
	c.AddNode("crn:b", map[string]interface{}{"z": float64(3)})
	c.UpdateNode("crn:a", map[string]interface{}{"y": float64(4)})

	nodes := c.Nodes()
	if len(nodes) != 2 || nodes[0].Crn != "crn:a" || nodes[1].Crn != "crn:b" {
		t.Fatalf("unexpected node order: %+v", nodes)
	}
	a := props(t, nodes[0].Properties)
	if a["y"] != float64(4) {
		t.Fatalf("late update lost: %+v", a)
	}
	b := props(t, nodes[1].Properties)
	if b["x"] != float64(1) || b["z"] != float64(3) {
		t.Fatalf("merge failed: %+v", b)
	}

	c.AddTypedEdge("crn:b", "crn:a", EdgeTypeFlowsTo, 1)
	c.AddTypedEdge("crn:a", "crn:b", EdgeTypeContains, 1)
	edges := c.Edges()
	if len(edges) != 2 || edges[0].SourceCrn != "crn:a" {
		t.Fatalf("edges not sorted: %+v", edges)
	}
	if n, e := c.Stats(); n != 2 || e != 2 {
		t.Fatalf("stats = %d/%d", n, e)
	}
}
