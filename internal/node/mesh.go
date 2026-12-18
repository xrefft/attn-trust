package node

import (
	"fmt"
	"sync"

	"github.com/xrefft/attn-trust/internal/model"
)

// Mesh is a convenience manager for spawning N independent sovereign HTTP Nodes,
// connecting P2P topologies, collecting snapshots, and shutting down cleanly.
// Each Node in the Mesh remains completely sovereign with its own key ring,
// local store, quota ledger, pre-screener, trust engine, and HTTP server.
type Mesh struct {
	mu      sync.RWMutex
	baseDir string
	nodes   []*Node
	byID    map[string]*Node
	byName  map[string]*Node
}

// NewMesh creates a Mesh manager. If baseDir == "", spawned nodes use fast
// in-memory stores unless overridden in their Config; otherwise each node gets
// its own isolated subdirectory under baseDir.
func NewMesh(baseDir string) *Mesh {
	return &Mesh{
		baseDir: baseDir,
		byID:    make(map[string]*Node),
		byName:  make(map[string]*Node),
	}
}

// SpawnNode creates, starts, and registers a new independent HTTP Node.
func (m *Mesh) SpawnNode(cfg Config) (*Node, error) {
	if cfg.BaseDir == "" && m.baseDir != "" {
		cfg.BaseDir = m.baseDir
	}
	n, err := NewNode(cfg)
	if err != nil {
		return nil, err
	}
	if err := n.Start(); err != nil {
		_ = n.Shutdown()
		return nil, err
	}

	m.mu.Lock()
	m.nodes = append(m.nodes, n)
	m.byID[n.ID()] = n
	m.byName[n.Name()] = n
	m.mu.Unlock()
	return n, nil
}

// GetNode returns a managed node by its canonical NodeID.
func (m *Mesh) GetNode(nodeID string) (*Node, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.byID[nodeID]
	return n, ok
}

// GetNodeByName returns a managed node by its human-readable Name.
func (m *Mesh) GetNodeByName(name string) (*Node, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.byName[name]
	return n, ok
}

// Nodes returns a slice of all nodes in spawn order.
func (m *Mesh) Nodes() []*Node {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Node, len(m.nodes))
	copy(out, m.nodes)
	return out
}

// Connect establishes a mutual, cryptographically verified P2P connection
// (live Ed25519 challenge-response handshake in both directions) between a and b.
func (m *Mesh) Connect(a, b *Node) error {
	if a == nil || b == nil {
		return fmt.Errorf("mesh: cannot connect nil node")
	}
	if a.ID() == b.ID() {
		return nil
	}
	if _, err := a.ConnectPeer(b.Addr()); err != nil {
		return fmt.Errorf("mesh: connect %s -> %s: %w", a.Name(), b.Name(), err)
	}
	if _, err := b.ConnectPeer(a.Addr()); err != nil {
		return fmt.Errorf("mesh: connect %s -> %s: %w", b.Name(), a.Name(), err)
	}
	return nil
}

// ConnectAll connects every pair of currently online nodes in a full mesh.
func (m *Mesh) ConnectAll() error {
	nodes := m.Nodes()
	for i := 0; i < len(nodes); i++ {
		if !nodes[i].IsOnline() {
			continue
		}
		for j := i + 1; j < len(nodes); j++ {
			if !nodes[j].IsOnline() {
				continue
			}
			if err := m.Connect(nodes[i], nodes[j]); err != nil {
				return err
			}
		}
	}
	return nil
}

// ConnectStar connects hub bidirectionally to every other online node in the mesh.
func (m *Mesh) ConnectStar(hub *Node) error {
	if hub == nil || !hub.IsOnline() {
		return fmt.Errorf("mesh: hub node must be online")
	}
	for _, n := range m.Nodes() {
		if n.ID() == hub.ID() || !n.IsOnline() {
			continue
		}
		if err := m.Connect(hub, n); err != nil {
			return err
		}
	}
	return nil
}

// Snapshots collects model.NodeSnapshot from every managed node.
func (m *Mesh) Snapshots() []model.NodeSnapshot {
	nodes := m.Nodes()
	out := make([]model.NodeSnapshot, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, n.Snapshot())
	}
	return out
}

// DetailedSnapshots collects DetailedNodeSnapshot from every managed node.
func (m *Mesh) DetailedSnapshots() []DetailedNodeSnapshot {
	nodes := m.Nodes()
	out := make([]DetailedNodeSnapshot, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, n.DetailedSnapshot())
	}
	return out
}

// Close cleanly shuts down all managed HTTP nodes.
func (m *Mesh) Close() error {
	nodes := m.Nodes()
	var firstErr error
	for _, n := range nodes {
		if err := n.Shutdown(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
