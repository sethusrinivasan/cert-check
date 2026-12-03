------------------------ MODULE CertCheckResumableScan ------------------------
(*
 * Formal TLA+ specification of the cert-check resumable SQLite scan lifecycle.
 *
 * Models content-addressed ingestion (INSERT OR IGNORE), bounded parallel
 * batch evaluation, atomic batch persistence, crash/interrupt recovery, and
 * full --rescan reset semantics as implemented in src/db.rs and src/scanner.rs.
 *)

EXTENDS Integers, FiniteSets

CONSTANTS
    CertIds,        \* Set of distinct certificate identities (by SHA-256 fingerprint)
    BatchSize,      \* Maximum certificates per atomic SQLite batch commit
    HasError(_)     \* Predicate modeling a certificate with parse/policy/blocklist failure

VARIABLES
    imported,       \* Set of imported certificate fingerprints
    state,          \* Function: CertIds -> {"absent", "pending", "scanned"}
    findings,       \* Function: CertIds -> SUBSET {"failure", "ok"}
    inFlight,       \* Subset of CertIds currently evaluated in worker batch before commit
    runCount,       \* Total scan runs started
    committedCount  \* Total certificates committed across runs

vars == <<imported, state, findings, inFlight, runCount, committedCount>>

TypeInvariant ==
    /\ imported \subseteq CertIds
    /\ state \in [CertIds -> {"absent", "pending", "scanned"}]
    /\ findings \in [CertIds -> SUBSET {"failure"}]
    /\ inFlight \subseteq imported
    /\ runCount \in Nat
    /\ committedCount \in Nat

Init ==
    /\ imported = {}
    /\ state = [c \in CertIds |-> "absent"]
    /\ findings = [c \in CertIds |-> {}]
    /\ inFlight = {}
    /\ runCount = 0
    /\ committedCount = 0

\* Content-addressed ingestion: new certificates enter as "pending"; duplicates are ignored.
Ingest(c) ==
    /\ c \in CertIds
    /\ c \notin imported
    /\ imported' = imported \cup {c}
    /\ state' = [state EXCEPT ![c] = "pending"]
    /\ UNCHANGED <<findings, inFlight, runCount, committedCount>>

\* Duplicate ingest is a no-op (INSERT OR IGNORE by SHA-256 fingerprint).
IngestDuplicate(c) ==
    /\ c \in imported
    /\ UNCHANGED vars

\* Claim up to BatchSize pending certificates for parallel inspection.
StartBatch ==
    /\ inFlight = {}
    /\ LET pending == {c \in imported : state[c] = "pending"}
       IN /\ pending # {}
          /\ \E batch \in SUBSET pending :
                /\ batch # {}
                /\ Cardinality(batch) <= BatchSize
                /\ inFlight' = batch
                /\ runCount' = runCount + 1
                /\ UNCHANGED <<imported, state, findings, committedCount>>

\* Atomically persist findings and transition batch rows from "pending" to "scanned".
CommitBatch ==
    /\ inFlight # {}
    /\ state' = [c \in CertIds |->
                    IF c \in inFlight THEN "scanned" ELSE state[c]]
    /\ findings' = [c \in CertIds |->
                    IF c \in inFlight
                    THEN IF HasError(c) THEN {"failure"} ELSE {}
                    ELSE findings[c]]
    /\ committedCount' = committedCount + Cardinality(inFlight)
    /\ inFlight' = {}
    /\ UNCHANGED <<imported, runCount>>

\* Process interruption / crash before SQLite transaction commit discards only inFlight.
Crash ==
    /\ inFlight # {}
    /\ inFlight' = {}
    /\ UNCHANGED <<imported, state, findings, runCount, committedCount>>

\* --rescan atomically resets all scanned certificates to pending and clears stale findings.
Rescan ==
    /\ inFlight = {}
    /\ imported # {}
    /\ state' = [c \in CertIds |->
                    IF c \in imported THEN "pending" ELSE "absent"]
    /\ findings' = [c \in CertIds |-> {}]
    /\ UNCHANGED <<imported, inFlight, runCount, committedCount>>

Next ==
    \/ \E c \in CertIds : Ingest(c) \/ IngestDuplicate(c)
    \/ StartBatch
    \/ CommitBatch
    \/ Crash
    \/ Rescan

\* Only normal progress steps carry fairness (Crash and Rescan remain adversarial).
Fairness ==
    /\ WF_vars(StartBatch)
    /\ WF_vars(CommitBatch)

Spec == Init /\ [][Next]_vars /\ Fairness

-----------------------------------------------------------------------------
(* Safety Invariants *)

\* Every imported certificate is strictly either pending or scanned; non-imported is absent.
PartitionInvariant ==
    \A c \in CertIds :
        /\ (c \in imported) <=> (state[c] \in {"pending", "scanned"})
        /\ (c \notin imported) <=> (state[c] = "absent")

\* Pending certificates never retain stale or partial findings.
NoPartialFindingsForPending ==
    \A c \in CertIds : state[c] = "pending" => findings[c] = {}

\* Uncommitted worker batch items remain "pending" until SQLite transaction commit.
AtomicBatchVisibility ==
    \A c \in inFlight : state[c] = "pending"

\* A certificate with a parse/policy/blocklist failure is never marked compliant once scanned.
FailureNeverCompliant ==
    \A c \in CertIds :
        (state[c] = "scanned" /\ HasError(c)) => ("failure" \in findings[c])

\* Liveness: without ongoing Rescan/Crash disruption, all pending certs become scanned.
EventuallyAllScanned ==
    []<>(\A c \in imported : state[c] = "scanned")

=============================================================================
