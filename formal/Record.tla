------------------------------- MODULE Record -------------------------------
\* The record a derived key keeps on the device, as src/handler/validator.c writes it, and what
\* the key signs from it.
\*
\* The record is two copies, each on a flash page of its own. load_mark reads the valid copy
\* with the higher sequence number; store_mark writes the next number over the other copy. A
\* vote or a block is checked against the record, the record is written, and then the device
\* signs.
\*
\* A power cut can stop any write. A record write cut short leaves its page blank or
\* unreadable: the check over the record's fields catches a torn page (the model takes it as
\* always caught; the check is 32 bits). The states of all derived keys share one page, with a
\* check over them all: a write of it cut short, for this key or another, leaves every key
\* KEY_NEW ("new").
\*
\* The host is free: any vote, any block, any number of times, in any order. The device has no
\* clock, so a host with a wrong one is one of these. A person is not free: starting a key,
\* importing an export and updating the app follow the steps of THREAT-MODEL.md, written below
\* as the guards marked PERSON.
\*
\* signed holds every message the key ever signed, on every install. Safe says that no two of
\* them are slashable.
\*
\* Variant "built" is the code. "unchecked_states" is the code before the states had their
\* check: a state was a byte of its own, and a cut write left in it what CutState says, either
\* "erased", as it was meant to be, 0 (KEY_NEW) or a value that is no state ("other"), or "any",
\* any value. The other variants each plant one fault, to show that the model finds what it is
\* meant to find.
\*
\* st is the key's byte on the page of states, and ok whether the page's check matches. The code
\* reads a state through its check (Checked): a page whose check fails reads "new" for every key.
\* A new install's page, all zeros, fails its check too. A cut write of the page leaves a check
\* that fails, and the byte, read only through the check, is kept as "new". In "unchecked_sign" a
\* cut leaves any byte, and a duty reads the byte without the check, while the start, the export
\* and the import still read it through the check. In "unchecked_states" there is no check.
\*
\* mark is whether the page of the mark holds it. set_key_state writes the mark before the first
\* write over a page of states that reads, and never again. The first screen says that the keys
\* need their records back when the mark is there and the page of states doesn't read (Warning).
\* held is no flash: whether a write of the page of states has landed on this install, so whether
\* the page has held a started key. WarnsTrue and WarnsCut say that the screen says it exactly
\* when such a page no longer reads. The variants "mark_at_start", "mark_after", "mark_on_states"
\* and "no_mark" each plant one fault in the mark.

EXTENDS Naturals, FiniteSets, TLC

CONSTANTS MaxEpoch, MaxSlot, MaxSeq, MaxInstall, Variant, CutState,
          Data   \* two model values: two different messages for one vote or one block

Variants == {"built",
             "unchecked_states", \* the states before their check, as in commit 24883a8
             "target_below",     \* a vote refused only below the recorded target
             "no_source",        \* no check of the source against the record
             "sign_first",       \* the signature leaves before the record is written
             "one_copy",         \* the record written over its only copy
             "first_copy",       \* the first valid copy read, not the latest
             "unchecked_sign",   \* a duty signed on the key's byte, without the page's check
             "mark_at_start",    \* the mark before any first write of the page, as in commit 4b8c9a3
             "mark_after",       \* the mark after the write of the page of states
             "mark_on_states",   \* the mark on the page of states, where a cut write can take it
             "no_mark"}          \* the warning on the page's check alone

ASSUME Variant \in Variants
ASSUME CutState \in {"erased", "any"}
ASSUME Cardinality(Data) = 2
ASSUME MaxEpoch \in Nat /\ MaxSlot \in Nat /\ MaxSeq \in Nat /\ MaxInstall \in Nat

(* The two messages play the same part: TLC counts a state and its swap once. *)
Symmetry == Permutations(Data)

Epochs == 0..MaxEpoch
Slots == 0..MaxSlot
States == {"new", "signing", "stopped", "other"}

(* What a cut write of the page of states leaves in this key's byte. *)
CutStates ==
    IF Variant = "unchecked_sign" THEN States
    ELSE IF Variant # "unchecked_states" THEN {"new"}
    ELSE IF CutState = "erased" THEN {"new", "other"}
    ELSE States

(* Whether a new install's page of states matches its check: only where there is none. *)
FreshOk == Variant = "unchecked_states"

(* A page of the record: blank as an install leaves it, unreadable, or a valid copy. *)
Page(k, s, a, src, tgt, b, sl) ==
    [kind |-> k, seq |-> s, a |-> a, src |-> src, tgt |-> tgt, b |-> b, slot |-> sl]
BlankPage == Page("blank", 0, FALSE, 0, 0, FALSE, 0)
BadPage == Page("bad", 0, FALSE, 0, 0, FALSE, 0)

(* An export a person holds; inst is the install it came from. *)
NoExport == [a |-> FALSE, src |-> 0, tgt |-> 0, b |-> FALSE, slot |-> 0, inst |-> MaxInstall + 1]

Vote(s, t, d) == <<"vote", s, t, d>>
Block(sl, d) == <<"block", sl, 0, d>>
IsVote(x) == x[1] = "vote"

VARIABLES page,       \* the two copies
          last,       \* the last copy a write completed on this install (for LastRead only)
          st,         \* the key's byte on the page of states, on this install
          ok,         \* whether the page of states matches its check
          mark,       \* whether the page of the mark holds it, on this install
          held,       \* whether a write of the page of states has landed on this install
          signed,     \* every message the key signed, on every install
          exports,    \* every export a person holds
          lastExport, \* the latest of them
          install,    \* how many updates so far
          started,    \* PERSON: a start or an import was tried on this install
          exported    \* PERSON: an export came out since the last such try

vars == <<page, last, st, ok, mark, held, signed, exports, lastExport, install, started, exported>>

(* read_states: the key's state as the code reads it, through the page's check. *)
Checked == IF ok THEN st ELSE "new"

(* The state a duty is signed on: through the check, but in "unchecked_sign". *)
ForDuty == IF Variant = "unchecked_sign" THEN st ELSE Checked

(* A write of the page of states cut short. *)
CutWrite ==
    IF Variant = "unchecked_states" THEN st' \in CutStates /\ UNCHANGED ok
    ELSE st' \in CutStates /\ ok' = FALSE

(* The mark once set_key_state has written it, before the page of states: when the page reads. *)
MarkBefore ==
    CASE Variant = "mark_at_start" -> TRUE
      [] Variant = "mark_after"    -> mark
      [] OTHER                     -> mark \/ ok

(* set_key_state(to), for this key, or for another key with to = Checked. The write of the page
   lands; or the power goes before it starts, in the write of the mark or after it; or the write
   of the page is cut short. *)
Landed(to) ==
    /\ st' = to
    /\ ok' = TRUE
    /\ held' = TRUE
    /\ IF Variant = "mark_after" THEN mark' \in {mark, TRUE} ELSE mark' = MarkBefore

Unwritten ==
    /\ UNCHANGED <<st, ok, held>>
    /\ mark' \in {mark, MarkBefore}

Torn ==
    /\ CutWrite
    /\ UNCHANGED held
    /\ IF Variant = "mark_on_states" THEN mark' \in {FALSE, MarkBefore} ELSE mark' = MarkBefore

StateWrite(to) == Landed(to) \/ Unwritten \/ Torn

-----------------------------------------------------------------------------
(* load_mark *)

Valid == {i \in {0, 1} : page[i].kind = "valid"}

Unreadable == \E i \in {0, 1} : page[i].kind = "bad"

Latest ==
    IF Valid = {} THEN BlankPage
    ELSE IF Variant = "first_copy" THEN page[CHOOSE i \in Valid : \A j \in Valid : i <= j]
    ELSE page[CHOOSE i \in Valid : \A j \in Valid : page[j].seq <= page[i].seq]

(* load_mark's answer: false when a copy is unreadable and none is valid. *)
Readable == Valid # {} \/ ~Unreadable

(* store_mark: the next number, written over the older copy. *)
Stored(m) == [m EXCEPT !.seq = m.seq + 1, !.kind = "valid"]

Where(n) == IF Variant = "one_copy" THEN 0 ELSE n.seq % 2

(* The write lands... *)
Write(n) == page' = [page EXCEPT ![Where(n)] = n] /\ last' = n

(* ...or is cut short, and leaves its page blank or unreadable. *)
Cut(n) == page' \in {[page EXCEPT ![Where(n)] = x] : x \in {BlankPage, BadPage}} /\ UNCHANGED last

(* An import or a floor: never below what the install holds, field by field, as the code does. *)
Raise(m, f) ==
    [m EXCEPT !.a = m.a \/ f.a,
              !.src = IF f.a THEN (IF m.a /\ m.src > f.src THEN m.src ELSE f.src) ELSE m.src,
              !.tgt = IF f.a THEN (IF m.a /\ m.tgt > f.tgt THEN m.tgt ELSE f.tgt) ELSE m.tgt,
              !.b = m.b \/ f.b,
              !.slot = IF f.b THEN (IF m.b /\ m.slot > f.slot THEN m.slot ELSE f.slot) ELSE m.slot]

(* A record covers what was signed when nothing signed is above it. *)
Covers(m, S) ==
    \A x \in S : IF IsVote(x) THEN m.a /\ x[2] <= m.src /\ x[3] <= m.tgt
                              ELSE m.b /\ x[2] <= m.slot

(* What handler_start_key takes: a flag at least, no value its flag does not cover, and no
   source above the target. *)
Floors ==
    {f \in [a : BOOLEAN, src : Epochs, tgt : Epochs, b : BOOLEAN, slot : Slots] :
        /\ f.a \/ f.b
        /\ f.src <= f.tgt
        /\ ~f.a => f.src = 0 /\ f.tgt = 0
        /\ ~f.b => f.slot = 0}

-----------------------------------------------------------------------------
(* The host's duties. The write lands and the signature leaves; or the power goes before the
   signature; or the write is cut short. *)

SignVote(s, t, d) ==
    LET m == Latest
        n == Stored([m EXCEPT !.a = TRUE, !.src = s, !.tgt = t])
        v == Vote(s, t, d)
        refused == \/ s > t
                   \/ /\ m.a
                      /\ \/ Variant # "no_source" /\ s < m.src
                         \/ IF Variant = "target_below" THEN t < m.tgt ELSE t <= m.tgt
    IN /\ ForDuty = "signing"
       /\ Readable
       /\ ~refused
       /\ \/ Write(n) /\ signed' = signed \cup {v}
          \/ Write(n) /\ UNCHANGED signed
          \/ Cut(n) /\ signed' = IF Variant = "sign_first" THEN signed \cup {v} ELSE signed
       /\ UNCHANGED <<st, ok, mark, held, exports, lastExport, install, started, exported>>

SignBlock(sl, d) ==
    LET m == Latest
        n == Stored([m EXCEPT !.b = TRUE, !.slot = sl])
        k == Block(sl, d)
    IN /\ ForDuty = "signing"
       /\ Readable
       /\ ~(m.b /\ sl <= m.slot)
       /\ \/ Write(n) /\ signed' = signed \cup {k}
          \/ Write(n) /\ UNCHANGED signed
          \/ Cut(n) /\ signed' = IF Variant = "sign_first" THEN signed \cup {k} ELSE signed
       /\ UNCHANGED <<st, ok, mark, held, exports, lastExport, install, started, exported>>

-----------------------------------------------------------------------------
(* What a person does on the device's screen. A write of the state lands, is cut before it
   starts, or is cut short. *)

(* handler_start_key without a floor: the key signs from this install's record. *)
StartNew ==
    /\ Checked \notin {"signing", "stopped"}
    /\ Readable
    /\ Covers(Latest, signed)   \* PERSON: as new only a key with no past beyond this record
    /\ StateWrite("signing")
    /\ started' = TRUE
    /\ exported' = FALSE
    /\ UNCHANGED <<page, last, signed, exports, lastExport, install>>

(* handler_start_key with a floor: the record first, then the state. *)
StartFloor(f) ==
    LET n == Stored(Raise(Latest, f))
    IN /\ Checked \notin {"signing", "stopped"}
       /\ Readable
       /\ Covers(Raise(Latest, f), signed)   \* PERSON: a floor at or above what the key signed
       /\ \/ Cut(n) /\ UNCHANGED <<st, ok, mark, held>>
          \/ Write(n) /\ StateWrite("signing")
       /\ started' = TRUE
       /\ exported' = FALSE
       /\ UNCHANGED <<signed, exports, lastExport, install>>

(* handler_export_record: only for a key that signs or is stopped (before the check: any state
   but KEY_NEW). The key stops, and the export leaves only once the stop is written. *)
Export ==
    LET m == Latest
        e == [a |-> m.a, src |-> m.src, tgt |-> m.tgt, b |-> m.b, slot |-> m.slot, inst |-> install]
    IN /\ IF Variant = "unchecked_states" THEN st # "new" ELSE Checked \in {"signing", "stopped"}
       /\ Readable
       /\ \/ /\ Landed("stopped")
             /\ exports' = exports \cup {e}
             /\ lastExport' = e
             /\ exported' = TRUE
          \/ /\ StateWrite("stopped")
             /\ UNCHANGED <<exports, lastExport, exported>>
       /\ UNCHANGED <<page, last, signed, install, started>>

(* handler_import_record: any export with the key's tag, in any state of the key. A record that
   can't be read counts as empty. The record first, then the state. *)
Import(e) ==
    LET n == Stored(Raise(Latest, e))
    IN /\ e.inst = install \/ e = lastExport   \* PERSON: after an update, the last export
       /\ \/ Cut(n) /\ UNCHANGED <<st, ok, mark, held>>
          \/ Write(n) /\ StateWrite("signing")
       /\ started' = TRUE
       /\ exported' = FALSE
       /\ UNCHANGED <<signed, exports, lastExport, install>>

(* A new version of the app, or of the OS: the app's memory starts empty. *)
Update ==
    /\ install < MaxInstall
    /\ exported \/ ~started   \* PERSON: a key started on this install is exported since
    /\ page' = [i \in {0, 1} |-> BlankPage]
    /\ last' = BlankPage
    /\ st' = "new"
    /\ ok' = FreshOk
    /\ mark' = FALSE
    /\ held' = FALSE
    /\ install' = install + 1
    /\ started' = FALSE
    /\ exported' = FALSE
    \* Exports of an earlier install, but the last one, can't be imported any more: dropped, so
    \* that TLC does not count them as states of their own.
    /\ exports' = exports \cap {lastExport}
    /\ UNCHANGED <<signed, lastExport>>

(* A write of the page of states for another key, cut short, or before it starts. *)
StatePageCut ==
    /\ Unwritten \/ Torn
    /\ UNCHANGED <<page, last, signed, exports, lastExport, install, started, exported>>

(* A write of the page of states for another key that lands: this key's byte is written again as
   it was read, through the check. *)
StatePageWrite ==
    /\ Landed(Checked)
    /\ UNCHANGED <<page, last, signed, exports, lastExport, install, started, exported>>

-----------------------------------------------------------------------------

Init ==
    /\ page = [i \in {0, 1} |-> BlankPage]
    /\ last = BlankPage
    /\ st = "new"
    /\ ok = FreshOk
    /\ mark = FALSE
    /\ held = FALSE
    /\ signed = {}
    /\ exports = {}
    /\ lastExport = NoExport
    /\ install = 0
    /\ started = FALSE
    /\ exported = FALSE

Step ==
    \/ \E s, t \in Epochs, d \in Data : SignVote(s, t, d)
    \/ \E sl \in Slots, d \in Data : SignBlock(sl, d)
    \/ StartNew
    \/ \E f \in Floors : StartFloor(f)
    \/ Export
    \/ \E e \in exports : Import(e)
    \/ Update
    \/ StatePageCut
    \/ StatePageWrite

Spec == Init /\ [][Step]_vars

(* Bounds for TLC: each write raises the sequence number. *)
Bounded == \A i \in {0, 1} : page[i].seq <= MaxSeq

-----------------------------------------------------------------------------

Slashable(x, y) ==
    \/ IsVote(x) /\ IsVote(y) /\ x # y /\ x[3] = y[3]          \* a double vote
    \/ IsVote(x) /\ IsVote(y) /\ x[2] < y[2] /\ y[3] < x[3]     \* x surrounds y
    \/ ~IsVote(x) /\ ~IsVote(y) /\ x # y /\ x[2] = y[2]        \* two blocks for one slot

Safe == \A x, y \in signed : ~Slashable(x, y)

(* Why it is safe: a key that signs has a record above everything it ever signed. *)
SigningCovers == Checked = "signing" /\ Readable => Covers(Latest, signed)

(* load_mark reads the last copy a write completed, once one has. *)
LastRead == last.kind = "valid" => Readable /\ Latest = last

(* keys_need_records(): the first screen says that the keys need their records back. *)
Warning == IF Variant = "no_mark" THEN ~ok ELSE mark /\ ~ok

(* It says so only once the page of states has held a started key on this install: never on a new
   install, nor after a first write cut short, which lost no started key... *)
WarnsTrue == Warning => held

(* ...and it says so whenever such a page no longer reads. *)
WarnsCut == held /\ ~ok => Warning

TypeOK ==
    /\ \A i \in {0, 1} : page[i].kind \in {"blank", "bad", "valid"}
    /\ st \in States
    /\ ok \in BOOLEAN
    /\ mark \in BOOLEAN
    /\ held \in BOOLEAN
    /\ install \in 0..MaxInstall
    /\ started \in BOOLEAN
    /\ exported \in BOOLEAN

(* Violated on purpose by reach.cfg: TLC shows a run where the key signs again after an update,
   with two votes and a block behind it, so the model is not safe by doing nothing. *)
NotReached ==
    ~(/\ install = MaxInstall
      /\ Checked = "signing"
      /\ Cardinality({x \in signed : IsVote(x)}) >= 2
      /\ \E x \in signed : ~IsVote(x))

=============================================================================
