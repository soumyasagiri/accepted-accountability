(* Non-Human Identity Delegation: machine-checked safety of the delegation protocol.
   Symbolic model. Signatures are perfect: a signed object exists only if a step created it.
   A manifest is modelled as the list it commits to (a perfect hash).
   The attacker controls every agent: step_link lets anyone sign any delegation at any time. *)
Require Import ZArith List Lia. Import ListNotations. Open Scope Z_scope.

Definition Org := nat. Definition Key := nat. Definition Power := nat. Definition Epoch := nat. Definition Party := nat.
Record Link := mkLink { parent : Key; child : Key; cap : Power -> option Z; lep : Org -> option Epoch; lexp : Z }.
Record Lease := mkLease { org : Org; agent : Key; epoch : Epoch; powers : Power -> option Z; manifest : list Link; expiry : Z }.
Record Rec := mkRec { party : Party; cur : Epoch; pw : Power -> option Z; man : list Link }.
(* Logs, used only to state theorems *)
Record Acc := mkAcc { a_org : Org; a_agent : Key; a_epoch : Epoch; a_party : Party; a_pw : Power -> option Z; a_man : list Link }.
Record Began := mkBegan { b_org : Org; b_agent : Key; b_epoch : Epoch; b_party : Party; b_links : list Link }.
Record Ended := mkEnded { e_org : Org; e_agent : Key; e_epoch : Epoch; e_time : Z }.
Record State := mkState { now : Z; reg : Org -> Key -> Rec; links : list Link; leases : list Lease;
                          accs : list Acc; begans : list Began; endeds : list Ended }.

Definition none : Power -> option Z := fun _ => None.
Definition upd (r : Org -> Key -> Rec) o a x := fun o' a' => if Nat.eq_dec o o' then if Nat.eq_dec a a' then x else r o' a' else r o' a'.

Section Protocol.
Variables (L eps : Z) (L_pos : 0 <= L) (eps_pos : 0 <= eps).
(* true: epochs are random, so no signed object can already name the next one. false: epochs are guessable. *)
Variable unpredictable : bool.

Definition unused (e : Epoch) (s : State) :=
  (forall o a, cur (reg s o a) <> e) /\ (forall x, In x (accs s) -> a_epoch x <> e) /\
  (forall b, In b (begans s) -> b_epoch b <> e) /\ (forall n, In n (endeds s) -> e_epoch n <> e).
Definition unguessed (e : Epoch) (s : State) := forall k o, In k (links s) -> lep k o <> Some e.

Inductive step : State -> State -> Prop :=
| step_time s d : 0 <= d -> step s (mkState (now s + d) (reg s) (links s) (leases s) (accs s) (begans s) (endeds s))
| step_link s k : step s (mkState (now s) (reg s) (k :: links s) (leases s) (accs s) (begans s) (endeds s))
| step_change s o a e q : unused e s -> (unpredictable = true -> unguessed e s) ->
    step s (mkState (now s) (upd (reg s) o a (mkRec q e none [])) (links s) (leases s) (accs s)
                    (mkBegan o a e q (links s) :: begans s) (mkEnded o a (cur (reg s o a)) (now s) :: endeds s))
| step_accept s o a P M : let r := reg s o a in
    step s (mkState (now s) (upd (reg s) o a (mkRec (party r) (cur r) P M)) (links s) (leases s)
                    (mkAcc o a (cur r) (party r) P M :: accs s) (begans s) (endeds s))
| step_issue s o a c : Z.abs (c - now s) <= eps -> let r := reg s o a in
    step s (mkState (now s) (reg s) (links s) (mkLease o a (cur r) (pw r) (man r) (c + L) :: leases s) (accs s) (begans s) (endeds s)).

Definition init (s : State) := (forall o a, pw (reg s o a) = none) /\ links s = [] /\ leases s = [] /\ accs s = [] /\ begans s = [] /\ endeds s = [].
Inductive reach : State -> Prop := | r0 s : init s -> reach s | rs s t : reach s -> step s t -> reach t.

Fixpoint chain (k : Key) (ks : list Link) := match ks with [] => True | l :: r => parent l = k /\ chain (child l) r end.
Definition allows (f : Power -> option Z) p x := exists c, f p = Some c /\ 0 <= x <= c.
(* What a resource of organization d checks, using its own clock v. *)
Definition accepts (s : State) (d : Org) (v : Z) (l : Lease) (ks : list Link) (p : Power) (x : Z) :=
  In l (leases s) /\ org l = d /\ Z.abs (v - now s) <= eps /\ v <= expiry l /\ allows (powers l) p x /\ chain (agent l) ks /\
  forall k, In k ks -> In k (links s) /\ v <= lexp k /\ (lep k d = Some (epoch l) \/ In k (manifest l)) /\ allows (cap k) p x.

Definition logged s o a e P M := P = none \/ exists c, In c (accs s) /\ a_org c = o /\ a_agent c = a /\ a_epoch c = e /\ a_pw c = P /\ a_man c = M.
Record Inv (s : State) : Prop := {
  i_exp : forall l, In l (leases s) -> expiry l <= now s + eps + L;
  i_end : forall l n, In l (leases s) -> In n (endeds s) -> org l = e_org n -> agent l = e_agent n -> epoch l = e_epoch n -> expiry l <= e_time n + eps + L;
  i_cur : forall n, In n (endeds s) -> cur (reg s (e_org n) (e_agent n)) <> e_epoch n;
  i_lease : forall l, In l (leases s) -> logged s (org l) (agent l) (epoch l) (powers l) (manifest l);
  i_reg : forall o a, logged s o a (cur (reg s o a)) (pw (reg s o a)) (man (reg s o a));
  i_party : forall b, In b (begans s) -> b_epoch b = cur (reg s (b_org b) (b_agent b)) -> b_party b = party (reg s (b_org b) (b_agent b));
  i_acc : forall c b, In c (accs s) -> In b (begans s) -> a_org c = b_org b -> a_agent c = b_agent b -> a_epoch c = b_epoch b -> a_party c = b_party b;
  i_old : unpredictable = true -> forall b k, In b (begans s) -> In k (b_links b) -> lep k (b_org b) <> Some (b_epoch b) }.

Lemma upd_cases r o a x o' a' : (o = o' /\ a = a' /\ upd r o a x o' a' = x) \/ ((o <> o' \/ a <> a') /\ upd r o a x o' a' = r o' a').
Proof. unfold upd. destruct (Nat.eq_dec o o'), (Nat.eq_dec a a'); auto. Qed.
Lemma logged_more s o a e P M c t : accs t = c :: accs s -> logged s o a e P M -> logged t o a e P M.
Proof. intros H [E | [y [I R]]]; [left; auto | right; exists y; rewrite H; simpl; auto]. Qed.

Lemma inv_init s : init s -> Inv s.
Proof. intros (P & K & Le & A & B & E). split; try rewrite Le; try rewrite A; try rewrite B; try rewrite E; simpl; try tauto. intros; left; apply P. Qed.

Lemma inv_step s t : Inv s -> step s t -> Inv t.
Proof.
  intros [X1 X2 X3 X4 X5 X6 X7 X8] H; destruct H as [s d Hd | s k | s o a e q Hu Hg | s o a P M r | s o a c Hc r].
  - split; simpl; auto. intros l I; specialize (X1 l I); lia.
  - split; simpl; auto.
  - destruct Hu as (U1 & U2 & U3 & U4). split; simpl; auto.
    + intros l n I [<- | J]; simpl; auto.
    + intros n [<- | J]; simpl.
      * destruct (upd_cases (reg s) o a (mkRec q e none []) o a) as [(_ & _ & ->) | ([N | N] & _)]; try congruence. simpl. intro F. apply (U1 o a). auto.
      * destruct (upd_cases (reg s) o a (mkRec q e none []) (e_org n) (e_agent n)) as [(_ & _ & ->) | (_ & ->)]; auto. simpl. intro F. apply (U4 n J). auto.
    + intros o' a'. destruct (upd_cases (reg s) o a (mkRec q e none []) o' a') as [(_ & _ & ->) | (_ & ->)]; [left; reflexivity | apply X5].
    + intros b [<- | J]; simpl.
      * destruct (upd_cases (reg s) o a (mkRec q e none []) o a) as [(_ & _ & ->) | ([N | N] & _)]; try congruence. reflexivity.
      * destruct (upd_cases (reg s) o a (mkRec q e none []) (b_org b) (b_agent b)) as [(_ & _ & ->) | (_ & ->)]; auto. simpl. intro F. destruct (U3 b J F).
    + intros c b I [<- | J]; simpl; eauto. intros _ _ F. destruct (U2 c I F).
    + intros G b k [<- | J]; simpl; eauto. intro I. apply Hg; auto.
  - split; simpl; auto.
    + intros n J. destruct (upd_cases (reg s) o a (mkRec (party r) (cur r) P M) (e_org n) (e_agent n)) as [(E1 & E2 & ->) | (_ & ->)]; auto. simpl. subst r. rewrite E1, E2. auto.
    + intros l I. eapply logged_more; [reflexivity | auto].
    + intros o' a'. destruct (upd_cases (reg s) o a (mkRec (party r) (cur r) P M) o' a') as [(<- & <- & ->) | (_ & ->)].
      * right. eexists. split; [left; reflexivity | simpl; auto].
      * eapply logged_more; [reflexivity | auto].
    + intros b J. destruct (upd_cases (reg s) o a (mkRec (party r) (cur r) P M) (b_org b) (b_agent b)) as [(E1 & E2 & ->) | (_ & ->)]; auto. simpl. subst r. rewrite E1, E2. auto.
    + intros c b [<- | I] J; simpl; eauto. intros E1 E2 E3. subst r. rewrite E1, E2 in *. symmetry. auto.
  - split; simpl; auto.
    + intros l [<- | I]; simpl; auto. lia.
    + intros l n [<- | I] J; simpl; eauto. intros E1 E2 E3. exfalso. apply (X3 n J). rewrite <- E1, <- E2. exact E3.
    + intros l [<- | I]; simpl; [apply X5 | apply X4; auto].
Qed.
Theorem inv s : reach s -> Inv s.
Proof. induction 1; eauto using inv_init, inv_step. Qed.

(* THEOREM 1. Once an epoch has ended, nothing relying on it is accepted later than L + 2 eps afterwards. *)
Theorem bounded_staleness s d v l ks p x n : reach s -> accepts s d v l ks p x ->
  In n (endeds s) -> e_org n = org l -> e_agent n = agent l -> e_epoch n = epoch l -> now s <= e_time n + L + 2 * eps.
Proof. intros R (I & _ & C & E & _) J E1 E2 E3. pose proof (i_end s (inv s R) l n I J (eq_sym E1) (eq_sym E2) (eq_sym E3)). lia. Qed.

(* THEOREMS 3 and 4. Every accepted use was approved by the resource's own organization, in that epoch,
   by the party named when the epoch began, for at least that amount; and no link on the path allows less. *)
Theorem every_use_was_accepted s d v l ks p x : reach s -> accepts s d v l ks p x ->
  exists c, In c (accs s) /\ a_org c = d /\ a_agent c = agent l /\ a_epoch c = epoch l /\ allows (a_pw c) p x /\ a_man c = manifest l /\
    (forall k, In k ks -> allows (cap k) p x) /\
    (forall b, In b (begans s) -> b_org b = d -> b_agent b = agent l -> b_epoch b = epoch l -> a_party c = b_party b).
Proof.
  intros R (I & O & _ & _ & A & _ & K). destruct (i_lease s (inv s R) l I) as [N | (c & J & E1 & E2 & E3 & E4 & E5)].
  - destruct A as (y & Y & _). rewrite N in Y. discriminate.
  - exists c. rewrite E4. repeat split; try congruence; auto; [intros k Hk; apply K; auto |].
    intros b B F1 F2 F3. apply (i_acc s (inv s R)); congruence.
Qed.

(* THEOREM 2. No hidden helpers: a delegation signed before the epoch began works only if the new party was shown it. *)
Theorem no_hidden_helpers s d v l ks p x b k : unpredictable = true -> reach s -> accepts s d v l ks p x ->
  In b (begans s) -> b_org b = d -> b_agent b = agent l -> b_epoch b = epoch l -> In k ks -> In k (b_links b) ->
  exists c, In c (accs s) /\ a_org c = d /\ a_agent c = agent l /\ a_epoch c = epoch l /\ a_party c = b_party b /\ In k (a_man c).
Proof.
  intros G R H B F1 F2 F3 Hk Old. destruct (every_use_was_accepted _ _ _ _ _ _ _ R H) as (c & J & E1 & E2 & E3 & _ & E5 & _ & P).
  exists c. repeat split; auto. rewrite E5. destruct H as (_ & _ & _ & _ & _ & _ & K). destruct (K k Hk) as (_ & _ & [N | M] & _); auto.
  exfalso. apply (i_old s (inv s R) G b k B Old). congruence.
Qed.

(* THEOREM 6. The protocol is not safe merely by refusing everything: disclosed helpers do resume, with their old links. *)
Theorem disclosed_helpers_resume s o a P M ks p x : reach s -> allows P p x -> chain a ks ->
  (forall k, In k ks -> In k (links s) /\ In k M /\ now s <= lexp k /\ allows (cap k) p x) ->
  exists t l, reach t /\ now t = now s /\ links t = links s /\ accepts t o (now t) l ks p x.
Proof.
  intros R A C K. set (r := reg s o a).
  set (s1 := mkState (now s) (upd (reg s) o a (mkRec (party r) (cur r) P M)) (links s) (leases s) (mkAcc o a (cur r) (party r) P M :: accs s) (begans s) (endeds s)).
  assert (R1 : reach s1) by (eapply rs; [exact R | apply step_accept]).
  assert (Q : reg s1 o a = mkRec (party r) (cur r) P M) by (simpl; destruct (upd_cases (reg s) o a (mkRec (party r) (cur r) P M) o a) as [(_ & _ & ->) | ([N | N] & _)]; congruence).
  eexists. exists (mkLease o a (cur r) P M (now s + L)). split; [eapply rs; [exact R1 | apply (step_issue s1 o a (now s))]; simpl; lia |].
  rewrite Q. simpl. split; [reflexivity | split; [reflexivity |]]. unfold accepts; simpl.
  split; [left; reflexivity | split; [reflexivity | split; [lia | split; [lia | split; [exact A | split; [exact C |]]]]]].
  intros k Hk. destruct (K k Hk) as (K1 & K2 & K3 & K4). auto.
Qed.

(* THEOREM 5. For ANY offline decision rule f: if it serves the agent throughout an outage of length T when nothing
   changed, it also serves it T after a change it could not hear about. Its view is what it held plus its clock. *)
Theorem outage_tradeoff (f : list Lease -> list Link -> Z -> bool) s o a e (q : Party) T : reach s -> 0 <= T -> unused e s -> unguessed e s ->
  (forall t, reach t -> reg t = reg s -> now s <= now t <= now s + T -> f (leases s) (links s) (now t) = true) ->
  exists t, reach t /\ now t = now s + T /\ In (mkEnded o a (cur (reg s o a)) (now s)) (endeds t) /\ cur (reg t o a) = e /\
            leases t = leases s /\ f (leases s) (links s) (now t) = true.
Proof.
  intros R HT U G Serve. eexists. split; [eapply rs; [eapply rs; [exact R | apply (step_change s o a e q); auto] | apply (step_time _ T HT)] |].
  simpl. repeat split; auto.
  - destruct (upd_cases (reg s) o a (mkRec q e none []) o a) as [(_ & _ & ->) | ([N | N] & _)]; congruence || reflexivity.
  - apply (Serve (mkState (now s + T) (reg s) (links s) (leases s) (accs s) (begans s) (endeds s))); simpl; auto; [eapply rs; [exact R | apply step_time; auto] | lia].
Qed.
End Protocol.

(* THEOREM 7. Random epochs are necessary. If epochs can be guessed, a seller can plant a helper that the buyer never saw. *)
Theorem guessable_epochs_are_unsafe : exists s l k b, reach 60 5 false s /\ accepts 5 s 0%nat (now s) l [k] 0%nat 1 /\
  In b (begans s) /\ b_epoch b = epoch l /\ In k (b_links b) /\ forall c, In c (accs s) -> ~ In k (a_man c).
Proof.
  set (one := fun _ : Power => Some 1). set (k := mkLink 1%nat 2%nat one (fun _ => Some 1%nat) 1000).
  set (z := mkState 0 (fun _ _ => mkRec 0%nat 0%nat none []) [] [] [] [] []).
  assert (R : reach 60 5 false z) by (apply r0; unfold init; simpl; auto 10).
  eapply rs in R; [| apply (step_link 60 5 false z k)].
  eapply rs in R; [| apply (step_change 60 5 false _ 0%nat 1%nat 1%nat 7%nat); [unfold unused; simpl; intuition discriminate | discriminate]].
  eapply rs in R; [| apply (step_accept 60 5 false _ 0%nat 1%nat one [])].
  eapply rs in R; [| apply (step_issue 60 5 false _ 0%nat 1%nat 0); simpl; lia].
  eexists. eexists. exists k. eexists. split; [exact R |]. simpl.
  assert (W : allows one 0%nat 1) by (exists 1; split; [reflexivity | lia]).
  split.
  - unfold accepts; simpl. split; [left; reflexivity |]. simpl.
    split; [reflexivity | split; [lia | split; [lia | split; [exact W | split; [auto |]]]]].
    intros k' [<- | []]. simpl. split; [auto | split; [lia | split; [auto | exact W]]].
  - split; [left; reflexivity | split; [reflexivity | split; [left; reflexivity |]]].
    intros c [<- | []]; simpl; auto.
Qed.
Print Assumptions no_hidden_helpers. Print Assumptions bounded_staleness. Print Assumptions every_use_was_accepted.
Print Assumptions disclosed_helpers_resume. Print Assumptions outage_tradeoff. Print Assumptions guessable_epochs_are_unsafe.
