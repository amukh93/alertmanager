// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Run the actual publisher against the private native HTTP handler.
func TestPairedPermit(t *testing.T) {
	python, script := os.Getenv("OSCAR_SCOPE_PYTHON"), os.Getenv("OSCAR_PUBLICATION_SCRIPT")
	if python == "" || script == "" {
		t.Skip("requires paired Correlator fixture")
	}
	r, server, _ := liveFixture(t, "true")
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	now := time.Now().UTC()
	store := r.receiver.store
	key := Key{"site", "vm", fmt.Sprintf("%064x", 1)}
	a := VMAlert{StartsAt: now, EndsAt: now.Add(time.Minute)}
	state, err := store.observeVMAlertAt(key, vmSource, a, policy(), now, nil, new(skippedEnds))
	require.NoError(t, err)
	require.Equal(t, Pending, state)
	cmd := exec.CommandContext(t.Context(), python, "-c", `
import sys,ssl,asyncio
from pathlib import Path
from uuid import uuid4
sys.path.insert(0,str(Path(sys.argv[1]).resolve().parents[1]/"src"))
from app.core.whole_publication import Publisher
client=Publisher(sys.argv[2],ssl.create_default_context(cafile=sys.argv[3]),b"p"*32,"site","vm","infra")
async def run():
    actor,request=str(uuid4()),str(uuid4())
    for _ in range(2):
        result=await client.release(actor,request,sys.argv[4],"restore <CPU> & disk")
        assert result.operation=="release"
asyncio.run(run())
`, script, server.URL, path, store.rows(t)[0].Episode())
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	require.True(t, store.rows(t)[0].Permit)
	a.EndsAt = now.Add(2 * time.Minute)
	state, err = store.observeVMAlertAt(key, vmSource, a, policy(), now.Add(time.Second), nil, new(skippedEnds))
	require.NoError(t, err)
	require.Equal(t, Immediate, state)
	require.Empty(t, store.deliveries(t))
}
