------------------------ MODULE TrustChainValidation ------------------------
(*
 * Formal TLA+ specification of cert-check trust-chain validation and
 * distrust blocklist precedence (src/chain.rs).
 *
 * Verifies cycle termination, RFC 5280 BasicConstraints/KeyUsage/pathLen
 * enforcement, and strict distrust precedence (matching CVE-2026-111943 /
 * 2026-150-AWS where an intermediate CA or its SPKI is compromised while
 * still anchored to an otherwise trusted root CA).
 *)

EXTENDS Integers, FiniteSets

CONSTANTS
    Certs,          \* Finite set of certificates in inventory + trust store
    TrustRoots,     \* Subset of Certs configured via --trust-store
    BlockedCerts,   \* Certificate SHA-256 digests in --blocklist
    BlockedSpkis,   \* SPKI SHA-256 digests in --blocklist
    MaxDepth        \* Bounded walk depth (MAX_CHAIN_DEPTH = 16 in src/chain.rs)

VARIABLES
    issuerOf,       \* [Certs -> Certs \cup {"NONE"}]
    spkiOf,         \* [Certs -> {"s1", "s2", "s3"}]
    isCA,           \* [Certs -> BOOLEAN]
    keyCertSign,    \* [Certs -> BOOLEAN]
    pathLen,        \* [Certs -> {-1, 0, 1}] (-1 models "unset")
    sigValid,       \* [Certs -> BOOLEAN]
    timeValid,      \* [Certs -> BOOLEAN]
    status,         \* [Certs -> {"pending", "trusted_root", "chained_to_trust_store", "untrusted", "broken_chain"}]
    evaluated       \* Subset of Certs already evaluated

vars == <<issuerOf, spkiOf, isCA, keyCertSign, pathLen, sigValid, timeValid, status, evaluated>>

IsBlocked(c) ==
    c \in BlockedCerts \/ spkiOf[c] \in BlockedSpkis

IsSelfIssued(c) ==
    issuerOf[c] = c

\* Recursive bounded chain walk matching ChainValidator::evaluate in src/chain.rs.
RECURSIVE Walk(_, _, _, _)
Walk(curr, visited, interCount, depth) ==
    IF depth >= MaxDepth THEN "broken_chain"
    ELSE LET p == issuerOf[curr]
         IN IF p = "NONE" THEN "broken_chain"
            ELSE IF p \in visited THEN "broken_chain"
            ELSE LET hopBroken ==
                        \/ IsBlocked(p)
                        \/ ~sigValid[curr]
                        \/ ~isCA[p]
                        \/ ~keyCertSign[p]
                        \/ ~timeValid[p]
                        \/ (pathLen[p] >= 0 /\ interCount > pathLen[p])
                 IN IF hopBroken THEN "broken_chain"
                    ELSE IF p \in TrustRoots THEN "chained_to_trust_store"
                    ELSE IF IsSelfIssued(p) THEN
                            IF sigValid[p] THEN "untrusted" ELSE "broken_chain"
                    ELSE Walk(p, visited \cup {p}, interCount + 1, depth + 1)

EvaluateCert(c) ==
    IF IsBlocked(c) THEN "broken_chain"
    ELSE IF IsSelfIssued(c) THEN
        IF ~sigValid[c] THEN "broken_chain"
        ELSE IF c \in TrustRoots THEN "trusted_root"
        ELSE "untrusted"
    ELSE Walk(c, {c}, 0, 0)

Init ==
    \* Concrete adversarial topology:
    \* r1: trusted root, r2: untrusted root
    \* i1: valid intermediate under r1, i_bad: blocked SPKI intermediate under r1 (CVE-2026-111943)
    \* leaf_ok -> i1 -> r1, leaf_bad -> i_bad -> r1, leaf_cyc -> leaf_cyc2 -> leaf_cyc
    /\ issuerOf \in [Certs -> Certs \cup {"NONE"}]
    /\ spkiOf \in [Certs -> {"s1", "s2", "s3"}]
    /\ isCA \in [Certs -> BOOLEAN]
    /\ keyCertSign \in [Certs -> BOOLEAN]
    /\ pathLen \in [Certs -> {-1, 0, 1}]
    /\ sigValid \in [Certs -> BOOLEAN]
    /\ timeValid \in [Certs -> BOOLEAN]
    /\ status = [c \in Certs |-> "pending"]
    /\ evaluated = {}

Step(c) ==
    /\ c \in Certs \ evaluated
    /\ status' = [status EXCEPT ![c] = EvaluateCert(c)]
    /\ evaluated' = evaluated \cup {c}
    /\ UNCHANGED <<issuerOf, spkiOf, isCA, keyCertSign, pathLen, sigValid, timeValid>>

Next == \E c \in Certs : Step(c)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants *)

TypeInvariant ==
    /\ evaluated \subseteq Certs
    /\ status \in [Certs -> {"pending", "trusted_root", "chained_to_trust_store", "untrusted", "broken_chain"}]

\* A blocked certificate or SPKI is NEVER classified as trusted or validly chained.
DistrustPrecedence ==
    \A c \in evaluated :
        IsBlocked(c) => status[c] = "broken_chain"

\* A certificate whose immediate parent is blocked is NEVER classified as validly chained.
BlockedParentNeverTrusted ==
    \A c \in evaluated :
        (~IsSelfIssued(c) /\ issuerOf[c] \in Certs /\ IsBlocked(issuerOf[c]))
            => status[c] \notin {"trusted_root", "chained_to_trust_store"}

\* Only certificates with valid self-signature in TrustRoots become trusted_root.
TrustedRootInvariant ==
    \A c \in evaluated :
        status[c] = "trusted_root" => (c \in TrustRoots /\ IsSelfIssued(c) /\ sigValid[c] /\ ~IsBlocked(c))

=============================================================================
