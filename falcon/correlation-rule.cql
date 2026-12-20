// Next-Gen SIEM > Rules > Create correlation rule: "House: repeated OpenShell blocks"
// Frequency 5 min (the minimum), window 5 min (= frequency), time = Ingested, trigger Summary, severity High,
// tick "Create case containing detection". Window = frequency on purpose: with a 10 min window each
// event is seen by two runs, and the second detection re-locked the house 3.5 min after an unlock
// (tested 19 Dec). Ingested time leaves no gap between windows. Trade-off: a burst of exactly two
// blocks that straddles a run boundary counts 1 + 1 and is missed; three or more always fire.
// Only the house bridge (8787) counts, so the base policy's routine denials
// (e.g. telemetry.openclaw.ai) never lock the house.
// house_test: the end-to-end tests mark their own deliberate denials, never the agent's.
// != also matches records without the field (CQL: a missing field fails every comparison but !=).
#event.module = "openshell"
| house_test != "true"
| action = "Denied"
| dst_endpoint.port = 8787
| count(as=blocks)
| blocks >= 2
