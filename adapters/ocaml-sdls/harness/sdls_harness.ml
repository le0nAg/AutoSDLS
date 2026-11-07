(* AutoSDLS adapter harness for ocaml-sdls: implements adapter-api/PROTOCOL.md v1.

   The SUT is the library's SA management, key management and data plane:
   - SA management: [Ep.decode_header] + [Sa.decode] parse the EP PDU and [Sa.incoming] /
     [Sa.set_arsn] / [Sa.set_arsnw] apply it to an [Sa.t] store; Rekey SA goes through
     [Otar.rekey_sa], the library's SA/key integration, which checks the keys are usable.
   - Key management (2026-10-21): [Otar.cmd_of_bytes] / [activation_cmd_of_bytes] / ... decode
     the PDU and [Otar.receive] / [activation] / [deactivation] / [destruction] apply it to an
     [Otar.t] receiver.
   - Data plane (2026-10-21): [Sdls.select_transmit] + [protect_frame] (ApplySecurity) and
     [Sdls.select_receive] + [unprotect_frame] (ProcessSecurity) on SPI_1's channel.
   - Anti-replay (2026-10-27): the D2 saved-byte and sequence-number boundary symbols and the
     D6 capture pair + OTAR_ALT (distinct 0xA6 material), as the CryptoLib harness.
   ocaml-sdls has no Recipient-side EP dispatcher yet (lib/ep.mli, "Protocol State Machine ... not
   yet implemented"), so the few lines that route a decoded PDU to its handler and the SA it names
   are this harness's, kept minimal and marked GLUE so a finding is never attributed to them.

   Concretization is done by hand here (spec layout, EP PDU_LEN in BITS, CCSDS 355.1-B-1
   5.3.2.3.2), not with the library's own [to_*_cmd_bytes], so an encoder/decoder pair that
   agrees with itself but not with the Blue Book still shows. Cryptography is the exception: the
   OTAR key blocks are encrypted with [Otar.encrypt_with_mkid] and frames are minted with
   [Sdls.protect_frame], as the CryptoLib harness mints with CryptoLib's own ApplySecurity.

   Dialect note (2026-10-16): up to 2bb8e22 the library's [Ep.codec] read PDU_LEN in bytes and
   this harness wrote bytes; from c581889 it reads bits (as the spec says) and rejects a length
   that is not a multiple of 8 ([`Invalid_length]). The harness now writes bits. SPIs and GVCIDs
   became the abstract [Spi.t] / [Gvcid.t] in the same change.

   Bindings (catalogue/alphabet.txt "BINDINGS"):
     SPI_1 -> 14 on GVCID (SCID 3, VCID 4)     SPI_UNBOUND -> 60000 (no SA)
     SPI_CTRL -> REFUSED (reserved by the alphabet)
     KEY_A -> session key 1, KEY_B -> session key 2, both installed and Active after RESET.
              Since c581889 the SA remembers the encryption key ids it has used and refuses to
              re-bind one (Rekey_rebinds_a_spent_key), so a second usable id is what makes key
              rotation observable (2026-10-16). This departs from the shared binding (KEY_B kept
              in Pre-Activation); PROC_WRONG_KEYSTATE uses a third, harness-only key instead.
     KEY_UNKNOWN -> 300 (no key), KEY_MASTER_MAX -> 127 (CryptoLib's last master id; this
              library keeps master and session keys apart, so here it is one more session id).
     KEY_RING_MAX / KEY_RING_OOB -> REFUSED: the receiver has no bounded key ring.
     Master key: id 0, Active (as CryptoLib's MASTER_KEY_ID).
     PROC_WRONG_KEYSTATE: SPI 62, Operational on GVCID (3, 5), bound to session key 3, which is
              installed but never activated. APPLY_NO_ACTIVE_SA: GVCID (3, 6), no SA. *)

open Sdls

let adapter_name = "ocaml-sdls"
let protocol_version = "1"
let spi_1_id = 14
let spi_unbound_id = 60000
let spi_1 = Spi.v spi_1_id
let spi_unbound = Spi.v spi_unbound_id
let scid = 3
let vcid = 4
let gvcid = Gvcid.v ~scid ~vcid
let key_a = 1
let key_b = 2
let key_c = 3 (* harness-only: installed, never activated *)
let key_unknown = 300
let key_master_max = 127
let master_kid = 0
let key_len = 32 (* AES-256 session keys *)
let spi_wk_id = 62
let spi_wk = Spi.v spi_wk_id
let vcid_wk = 5
let vcid_no_sa = 6

let caps =
  [ "CREATE_SA(SPI_1)"; "REKEY_SA(SPI_1,KEY_A)"; "REKEY_SA(SPI_1,KEY_B)"; "START_SA(SPI_1)"; "STOP_SA(SPI_1)";
    "EXPIRE_SA(SPI_1)"; "DELETE_SA(SPI_1)"; "SET_ARSN(SPI_1)"; "SET_ARSNW(SPI_1)";
    "CREATE_SA(SPI_UNBOUND)"; "REKEY_SA(SPI_1,KEY_UNKNOWN)"; "REKEY_SA(SPI_1,KEY_MASTER_MAX)";
    (* key management: B0, B1, B2 (the master-range id only) *)
    "OTAR(KEY_A)"; "ACTIVATE_KEY(KEY_A)"; "DEACTIVATE_KEY(KEY_A)"; "DESTROY_KEY(KEY_A)";
    "ACTIVATE_KEY(KEY_UNKNOWN)"; "DEACTIVATE_KEY(KEY_UNKNOWN)"; "OTAR_BADMAC(KEY_A)"; "OTAR_BADTLV(KEY_A)";
    "OTAR(KEY_MASTER_MAX)"; "ACTIVATE_KEY(KEY_MASTER_MAX)"; "DEACTIVATE_KEY(KEY_MASTER_MAX)";
    "DESTROY_KEY(KEY_MASTER_MAX)";
    (* data plane: D0 (no PROC_BAD_PAD: pl_len 0, no Pad Length field) and D1 *)
    "APPLY_VALID"; "APPLY_NO_ACTIVE_SA"; "PROC_VALID"; "PROC_BAD_SPI"; "PROC_BAD_MAC"; "PROC_REPLAYED_SN";
    "PROC_SN_OUT_OF_WINDOW"; "PROC_TRUNCATED"; "PROC_FUTURE_SN"; "PROC_WRONG_KEYSTATE";
    (* anti-replay: D2 (saved bytes, sequence-number boundaries) and D6 (capture pair, OTAR_ALT) *)
    "PROC_SAVED"; "PROC_SN_WINDOW_EDGE"; "PROC_SN_ZERO"; "PROC_SN_MAX"; "PROC_SN_PREVIOUS";
    "CAPTURE_FRAME"; "PROC_CAPTURED"; "OTAR_ALT(KEY_A)" ]

(* ---- status codes: ocaml-sdls reports variants, the protocol wants an integer. This table
   is the adapter's, documented in adapter.yaml. ---------------------------------------- *)

let ok = (0, "OK")

(* A harness outcome, no SUT call, as the CryptoLib adapter's -10000. *)
let no_frame = (-10000, "NO_FRAME")

let code_of_mgmt_error : Sa.mgmt_error -> int * string = function
  | Invalid_state_transition _ -> (1, "INVALID_STATE_TRANSITION")
  | Rekey_rebinds_a_spent_key -> (2, "REKEY_REBINDS_A_SPENT_KEY")
  | Invalid_arsn_length _ -> (3, "INVALID_ARSN_LENGTH")
  | Invalid_arsnw _ -> (4, "INVALID_ARSNW")
  | Arsn_requires_authentication -> (5, "ARSN_REQUIRES_AUTHENTICATION")

let code_of_dispatch_error : Sa.dispatch_error -> int * string = function
  | Invalid_service_group _ -> (12, "DISPATCH_INVALID_SERVICE_GROUP")
  | Invalid_procedure_id _ -> (13, "INVALID_PROCEDURE_ID")
  | Missing_managed_length _ -> (14, "MISSING_MANAGED_LENGTH")
  | Truncated -> (15, "TRUNCATED")
  | Invalid -> (16, "INVALID")

let code_of_otar_error : Otar.error -> int * string = function
  | Auth_failure -> (22, "OTAR_AUTH_FAILURE")
  | Master_key_not_found _ -> (20, "MASTER_KEY_NOT_FOUND")
  | Key_not_found _ -> (20, "KEY_NOT_FOUND")
  | Master_key_not_active _ -> (21, "MASTER_KEY_NOT_ACTIVE")
  | Key_error _ -> (21, "KEY_ERROR")
  | Key_not_pending _ -> (21, "KEY_NOT_PENDING")
  | Sa_error m -> code_of_mgmt_error m
  | Invalid_iv_length -> (26, "OTAR_INVALID_IV_LENGTH")
  | Empty_key_list -> (26, "OTAR_EMPTY_KEY_LIST")
  | Key_length_mismatch -> (26, "OTAR_KEY_LENGTH_MISMATCH")
  | Crypto_error _ -> (99, "OTAR_CRYPTO_ERROR")

let code_of_frame_error : Sdls.error -> int * string = function
  | Unknown_sa _ -> (24, "UNKNOWN_SA")
  | Reserved_spi _ -> (24, "RESERVED_SPI")
  | Sa_not_associated _ -> (24, "SA_NOT_ASSOCIATED")
  | SA_not_operational _ -> (25, "SA_NOT_OPERATIONAL")
  | No_operational_sa_for_gvcid _ -> (25, "NO_OPERATIONAL_SA_FOR_GVCID")
  | Auth_failure -> (22, "AUTH_FAILURE")
  | Anti_replay_failure _ -> (23, "ANTI_REPLAY_FAILURE")
  | Invalid_frame_length -> (26, "INVALID_FRAME_LENGTH")
  | Missing_key _ -> (21, "MISSING_KEY")
  | Ambiguous_transmit_sa _ -> (99, "AMBIGUOUS_TRANSMIT_SA")
  | IV_exhausted -> (99, "IV_EXHAUSTED")
  | SN_exhausted -> (99, "SN_EXHAUSTED")
  | _ -> (99, "FRAME_ERROR")

(* ---- SA store, key receiver, the Initiator's key copies ------------------------------- *)

let db = ref (Sa.in_memory ())
let otar = ref (Otar.in_memory ())
let master_material = Bytes.make key_len '\x4D'
let otar_fill = '\x5A' (* the material OTAR uploads, as CryptoLib's *)
let otar_alt_fill = '\xA6' (* the distinct material OTAR_ALT uploads, so a rotation is observable *)
let initial_keys = [ (key_a, '\x11'); (key_b, '\x22'); (key_c, '\x33') ]

(* What the Initiator believes each session key holds: the material it minted frames with.
   RESET restores it, an accepted OTAR replaces it. *)
let ground : (int, Bytes.t) Hashtbl.t = Hashtbl.create 8

(* The last frame APPLY_VALID produced, until PROC_VALID consumes it. *)
let applied : Bytes.t option ref = ref None

(* Anti-replay (D2/D6, 2026-10-27), mirroring the CryptoLib harness: [last_applied] is the saved
   slot (survives PROC_VALID, the next apply overwrites it, PROC_SAVED delivers it), [captured]
   the frozen capture slot (CAPTURE_FRAME copies the saved bytes, later applies leave it
   untouched, PROC_CAPTURED delivers it). RESET clears both. *)
let last_applied : Bytes.t option ref = ref None
let captured : Bytes.t option ref = ref None

(* The mint context of [applied]: [ground_gen] bumps on every accepted OTAR upload (each replaces
   material), [applied_bind] is the SA key binding the frame was protected under. PROC_VALID
   reuses the frame only while both still hold, else it re-mints under the current keys: after a
   rotation the saved SN can still be in-window, and delivering the old bytes had the SUT refuse
   a "fresh valid frame" (2026-10-27, AGENTS harness rule 2; the CryptoLib twin of this rule is
   its valid_frame ARSN-window check, and CryptoLib needs no material check because it mints
   from the SUT's own keyring). *)
let ground_gen = ref 0
let applied_gen = ref (-1)
let applied_bind : (Keyid.t * Keyid.t) ref =
  ref (Keyid.of_int_exn key_a, Keyid.of_int_exn key_a)

let secret b = Secret.of_bytes (Bytes.copy b)

(* GLUE: the SA a PDU addresses. An SPI with no entry is an SA that does not exist, which the
   library models as [Sa.disabled] (the Null state of fig 2-2); [Sa.incoming] decides what a
   directive does to it. *)
let entry_of spi =
  match Sa.find !db spi with Some e -> e | None -> Sa.disabled ~spi ~gvcid

let reset () =
  db := Sa.in_memory ();
  (* baseline shared with the other adapters: SPI_1 exists and is Unkeyed *)
  Sa.set !db spi_1 (Sa.unkeyed ~spi:spi_1 ~gvcid);
  Sa.set !db spi_wk
    (Sa.v ~acs:(Some Sa.AES_256_CMAC) ~ek_id:(Keyid.of_int_exn key_c) ~ak_id:(Keyid.of_int_exn key_c)
       ~spi:spi_wk ~gvcid:(Gvcid.v ~scid ~vcid:vcid_wk) ());
  let o = Otar.in_memory () in
  Otar.add_master_key o ~mkid:master_kid (secret master_material);
  ignore (Otar.activate_master_key o master_kid);
  Hashtbl.reset ground;
  List.iter
    (fun (kid, fill) ->
      let m = Bytes.make key_len fill in
      Hashtbl.replace ground kid m;
      Otar.install_plaintext_key o { Otar.kid; material = secret m })
    initial_keys;
  ignore (Otar.activation o { Otar.kids = [ key_a; key_b ] });
  otar := o;
  applied := None;
  last_applied := None;
  captured := None

(* ---- concretization ------------------------------------------------------------------ *)

let sg_key_mgmt = 0 (* Key_management *)
let sg_sa_mgmt = 1 (* Sa_management_ir: Initiator -> Recipient *)

let ep_pdu ?(sg = sg_sa_mgmt) ~pid (data : Bytes.t) =
  let n = Bytes.length data in
  let b = Bytes.create (3 + n) in
  Bytes.set_uint8 b 0 ((sg lsl 4) lor (pid land 0xF));
  Bytes.set_uint16_be b 1 (8 * n);
  (* PDU_LEN in bits (355.1-B-1 5.3.2.3.2), as Ep.codec reads it from c581889 on *)
  Bytes.blit data 0 b 3 n;
  b

let with_spi spi (rest : Bytes.t) =
  let b = Bytes.create (2 + Bytes.length rest) in
  Bytes.set_uint16_be b 0 spi;
  Bytes.blit rest 0 b 2 (Bytes.length rest);
  b

(* Create SA data after the SPI (fig 5-16): the same managed parameters as the other adapters
  : AEAD, 12-byte IV, 16-byte MAC, no SN/PL on the wire, cipher suites named with this
   library's own codepoints, ARSN window 5. *)
let create_sa_payload () =
  let buf = Buffer.create 32 in
  let block8 s =
    Buffer.add_uint8 buf (String.length s);
    Buffer.add_string buf s
  in
  Buffer.add_uint8 buf ((1 lsl 7) lor (1 lsl 6) lor 12);
  (* enc, auth, iv_field_len *)
  Buffer.add_uint8 buf 0;
  (* sn_field_len 0, pl_field_len 0 *)
  Buffer.add_uint8 buf 16;
  (* mac_field_len *)
  block8 (String.make 1 (Char.chr (Sa.int_of_ecs Sa.AES_256_GCM)));
  block8 (String.make 12 '\000');
  block8 (String.make 1 (Char.chr (Sa.int_of_acs Sa.AES_256_CMAC)));
  Buffer.add_uint16_be buf 0;
  (* abm: 16-bit length, empty *)
  block8 "";
  (* arsn *)
  block8 "\005";
  (* arsn window *)
  Buffer.to_bytes buf

let gvcid_group = (0 lsl 28) lor (scid lsl 12) lor (vcid lsl 6) lor 0

let concretize ~pid ~spi ~key_id ?(arsnw = 5) ?(arsn = Bytes.make 4 '\000') () : Bytes.t =
  let data =
    match pid with
    | 0x01 -> with_spi spi (create_sa_payload ())
    | 0x06 ->
        (* Rekey (fig 5-14): enc key id, auth key id, ARSN (sn_len = 4), IV (12) *)
        let b = Bytes.make 20 '\000' in
        Bytes.set_uint16_be b 0 key_id;
        Bytes.set_uint16_be b 2 key_id;
        with_spi spi b
    | 0x0B ->
        let b = Bytes.create 4 in
        Bytes.set_int32_be b 0 (Int32.of_int gvcid_group);
        with_spi spi b
    | 0x0A -> with_spi spi arsn (* Set ARSN: sn_len bytes, zeros or the A5 ARSN_MAX *)
    | 0x05 ->
        let b = Bytes.create 2 in
        Bytes.set_uint16_be b 0 arsnw;
        with_spi spi b (* Set ARSN window: 16-bit, 5 by default (the plain symbol) *)
    | _ -> with_spi spi Bytes.empty (* Stop, Expire, Delete *)
  in
  ep_pdu ~pid data

(* Key Activation / Deactivation / Destruction (5.4.2.2-5.4.2.4): one 16-bit Key ID. *)
let key_pdu ~pid ~key_id =
  let b = Bytes.create 2 in
  Bytes.set_uint16_be b 0 key_id;
  ep_pdu ~sg:sg_key_mgmt ~pid b

(* OTAR (5.4.2.1.2): master key id, IV, (encrypted key id, encrypted key) blocks, MAC. The
   blocks and the MAC are AES-GCM under the master key, computed with the library's own
   [Otar.encrypt_with_mkid]; the layout around them is ours. OTAR_ALT uploads 0xA6 instead of
   0x5A, so a key rotation is observable. *)
let otar_iv = Bytes.make 12 '\000' (* fixed: determinism over hygiene, as CryptoLib's *)

let otar_pdu variant ~key_id =
  let fill = if variant = `Alt then otar_alt_fill else otar_fill in
  let pk = { Otar.kid = key_id; material = secret (Bytes.make key_len fill) } in
  match Otar.encrypt_with_mkid ~master_key:(secret master_material) ~mkid:master_kid ~iv:otar_iv [ pk ] with
  | Error e -> Fmt.failwith "OTAR minting failed: %a" Otar.pp_error e
  | Ok c ->
      let buf = Buffer.create 64 in
      Buffer.add_uint16_be buf c.mkid;
      Buffer.add_bytes buf c.iv;
      List.iter
        (fun (k : Otar.encrypted_key_block) ->
          Buffer.add_uint16_be buf k.ekid;
          (* OTAR_BADTLV: the key block one byte short of 2 + key_len *)
          Buffer.add_bytes buf (if variant = `Bad_tlv then Bytes.sub k.ek 0 (key_len - 1) else k.ek))
        c.keys;
      let mac = Bytes.copy c.mac in
      if variant = `Bad_mac then
        Bytes.set_uint8 mac (Bytes.length mac - 1) (Bytes.get_uint8 mac (Bytes.length mac - 1) lxor 1);
      Buffer.add_bytes buf mac;
      ep_pdu ~sg:sg_key_mgmt ~pid:0x01 (Buffer.to_bytes buf)

(* ---- dispatch (the SUT boundary) ------------------------------------------------------ *)

let keyid_of_bytes = function
  | Some b when Bytes.length b = 2 -> Keyid.of_int (Bytes.get_uint16_be b 0)
  | _ -> None

let store spi (e : Sa.entry) = Sa.set !db spi e

let apply (pdu : Sa.pdu) : int * string =
  let mgmt spi r = match r with Ok e -> store spi e; ok | Error m -> code_of_mgmt_error m in
  match pdu with
  | Create c -> mgmt c.spi (Sa.incoming (entry_of c.spi) Sa.Directive.Create)
  | Delete c -> mgmt c.spi (Sa.incoming (entry_of c.spi) Sa.Directive.Delete)
  | Start c -> mgmt c.spi (Sa.incoming (entry_of c.spi) Sa.Directive.Start)
  | Stop c -> mgmt c.spi (Sa.incoming (entry_of c.spi) Sa.Directive.Stop)
  | Expire c -> mgmt c.spi (Sa.incoming (entry_of c.spi) Sa.Directive.Expire)
  | Rekey c -> (
      let e = entry_of c.spi in
      (* GLUE: an absent optional key id keeps the bound one *)
      let ek_id = Option.value (keyid_of_bytes c.new_enc_key_id) ~default:e.dyn.ek_id in
      let ak_id = Option.value (keyid_of_bytes c.new_auth_key_id) ~default:e.dyn.ak_id in
      (* the library's SA/key integration: both keys must be usable session keys, then
         [Sa.incoming] (2026-10-21; before, [Sa.incoming] alone, which ignores the keys) *)
      match Otar.rekey_sa !otar ~ek_id ~ak_id e with
      | Ok e' -> store c.spi e'; ok
      | Error err -> code_of_otar_error err)
  | Set_arsn c -> mgmt c.spi (Sa.set_arsn ~arsn:c.arsn (entry_of c.spi))
  | Set_arsnw c -> mgmt c.spi (Sa.set_arsnw ~arsnw:c.arsnw (entry_of c.spi))
  | Read_arsn_cmd _ | Read_arsn_reply _ | Status_cmd _ | Status_reply _ -> (17, "NOT_A_DIRECTIVE")

(* The outcome of Key Activation / Deactivation / Destruction: the first refused Key ID, unknown
   or in a state its action does not apply to. *)
let key_action_status failed =
  match failed with
  | [] -> ok
  | kid :: _ -> if Otar.key !otar kid = None then (20, "KEY_NOT_FOUND") else (21, "KEY_STATE_REFUSED")

let key_mgmt (hdr : Ep.header) (data : Bytes.t) : int * string =
  let malformed = (26, "KEY_PDU_MALFORMED") in
  (* GLUE: no Recipient dispatcher; the PID picks the handler, and the managed parameters of
     table 6-1 (key length, 16-byte MAC) are the receiver's *)
  match hdr.procedure_id with
  | 0x01 -> (
      match Otar.cmd_of_bytes ~key_len ~mac_len:16 ~body_len:(Bytes.length data) data with
      | Error _ -> malformed
      | Ok c -> ( match Otar.receive !otar c with Ok _ -> ok | Error e -> code_of_otar_error e))
  | 0x02 -> (
      match Otar.activation_cmd_of_bytes data with
      | Error _ -> malformed
      | Ok c -> key_action_status (Otar.activation !otar c).failed_kids)
  | 0x03 -> (
      match Otar.deactivation_cmd_of_bytes data with
      | Error _ -> malformed
      | Ok c -> key_action_status (Otar.deactivation !otar c).failed_kids)
  | 0x06 -> (
      match Otar.destruction_cmd_of_bytes data with
      | Error _ -> malformed
      | Ok c -> key_action_status (Otar.destruction !otar c).failed_kids)
  | _ -> (13, "INVALID_PROCEDURE_ID")

let send (wire : Bytes.t) : int * string =
  match Ep.decode_header wire 0 with
  | Error `Truncated -> (10, "EP_TRUNCATED")
  | Error `Invalid_sg -> (11, "EP_INVALID_SERVICE_GROUP")
  | Error `Invalid_length -> (18, "EP_INVALID_LENGTH")
  | Ok hdr when hdr.service_group = Ep.Key_management ->
      key_mgmt hdr (Bytesrw.Bytes.Slice.to_bytes hdr.data)
  | Ok hdr -> (
      let data = Bytesrw.Bytes.Slice.to_bytes hdr.data in
      (* GLUE: the managed lengths [Sa.decode] needs come from the addressed SA's config *)
      let spi =
        if Bytes.length data >= 2 then
          Option.value (Spi.of_int (Bytes.get_uint16_be data 0)) ~default:spi_1
        else spi_1
      in
      let cfg = (entry_of spi).config in
      match
        Sa.decode ~sn_len:cfg.sn_len ~new_enc_key_id_len:(Some 2) ~new_auth_key_id_len:(Some 2)
          ~new_arsn_len:cfg.sn_len ~new_iv_len:(Some cfg.iv_len) hdr data
      with
      | Error e -> code_of_dispatch_error e
      | Ok pdu -> apply pdu)

(* ---- data plane ------------------------------------------------------------------------ *)

(* Frames on SPI_1: TC primary header (5) | SPI (2) | IV (12) | SN (4) | data (8) | MAC (16).
   The library's SA keeps one sequence-number field for both directions (the IV and the ARSN
   [protect_frame] advances are the ones [unprotect_frame] checks against), so frames are minted
   on a copy of the Recipient's SA with a chosen sequence number and never stored back, as the
   CryptoLib harness mints (chosen-counter): only ProcessSecurity moves the Recipient's ARSN.
     APPLY_VALID        [select_transmit] on SPI_1's channel, then [protect_frame] with the
                        Recipient's keys and the next sequence number; the frame is kept until
                        PROC_VALID consumes it.
     APPLY_NO_ACTIVE_SA [select_transmit] on GVCID (3, 6), where no SA exists.
     PROC_VALID         the kept frame while it is still fresh for the Recipient, else a freshly
                        minted one: a valid frame reaching ProcessSecurity is never a replay.
     PROC_BAD_MAC / PROC_BAD_SPI / PROC_TRUNCATED
                        the valid frame with its last MAC byte flipped / SPI_UNBOUND in the SPI
                        field / cut after the Security Header.
     PROC_REPLAYED_SN / PROC_SN_OUT_OF_WINDOW / PROC_FUTURE_SN
                        minted with sequence number = last accepted / last + window + 1 /
                        last + 4096, read from the Recipient's SA at step time.
     PROC_WRONG_KEYSTATE a frame minted for SPI 62 (Operational, key 3 never Active).
     PROC_SAVED         identical bytes from the last apply, retained across processing;
                        NO_FRAME before any successful apply. RESET clears the saved bytes.
     CAPTURE_FRAME      copy the saved bytes to a separate slot; later applies leave it untouched.
     PROC_CAPTURED      deliver that capture unchanged; NO_FRAME when empty. RESET clears it.
     PROC_SN_WINDOW_EDGE / PROC_SN_ZERO / PROC_SN_MAX / PROC_SN_PREVIOUS
                        receiver ARSN + window / 0 / all ones / receiver ARSN - 1, at the SN
                        width the SA configures (CryptoLib's 16-bit rule, generalised).
   The Initiator mints with its own key copies ([ground]); when it cannot (no key bound), the
   PROC_* symbols feed the same layout with a zero MAC, so the answer is always ProcessSecurity's
   own. *)

let tc_hdr_len = 5
let payload = Bytes.of_string "\xC0\xFF\xEE\x01\x02\x03\x04\x05"
let future_jump = 4096

let tc_header ~vcid ~len =
  let b = Bytes.create tc_hdr_len in
  (* version 00, bypass 0, control 0, spare 00, SCID (10) | VCID (6), frame length - 1 (10),
     frame sequence number *)
  Bytes.set_uint16_be b 0 (scid land 0x3FF);
  Bytes.set_uint16_be b 2 (((vcid land 0x3F) lsl 10) lor ((len - 1) land 0x3FF));
  Bytes.set_uint8 b 4 0;
  b

let frame_len (e : Sa.entry) = tc_hdr_len + sec_hdr_len e + Bytes.length payload + e.config.mac_len
let sn_off = tc_hdr_len + 2 + 12

let int_of_be b = Bytes.fold_left (fun acc c -> (acc lsl 8) lor Char.code c) 0 b

let be_of_int ~len n =
  let b = Bytes.make len '\000' in
  for i = 0 to len - 1 do
    Bytes.set_uint8 b (len - 1 - i) ((n lsr (8 * i)) land 0xFF)
  done;
  b

let sn_mask (e : Sa.entry) = (1 lsl (8 * e.config.sn_len)) - 1
let last_sn (e : Sa.entry) = int_of_be e.dyn.arsn

(* [Sa.state] is private: the Operational value, taken from an SA [Sa.v] builds Operational. *)
let operational = (Sa.v ~spi:spi_1 ~gvcid ()).dyn.lifecycle

(* The Initiator's copy of SA [e], about to send sequence number [sn]; the IV follows it. *)
let sender (e : Sa.entry) sn =
  let sn = sn land sn_mask e in
  { e with dyn = { e.dyn with lifecycle = operational; arsn = be_of_int ~len:e.config.sn_len sn;
                              iv = be_of_int ~len:e.config.iv_len sn } }

let keystore_of (keys : (int * Bytes.t) list) =
  let ks = Keystore.in_memory () in
  List.iter
    (fun (kid, m) ->
      let id = Keyid.of_int_exn kid in
      Keystore.add ks id (secret m);
      ignore (Keystore.activate ks id))
    keys;
  ks

let ground_keys () = keystore_of (Hashtbl.fold (fun kid m acc -> (kid, m) :: acc) ground [])

(* GLUE: the data plane's keystore is the key receiver's Active session keys, through the
   library's own bridge [Otar.populate_keystore] (which adds them Pre-active), then activated. *)
let recipient_keys () =
  let ks = Keystore.in_memory () in
  Otar.populate_keystore !otar ks;
  List.iter (fun kid -> ignore (Keystore.activate ks (Keyid.of_int_exn kid))) (Otar.active_keys !otar);
  ks

let protect ~keys ~vcid (e : Sa.entry) sn =
  protect_frame ~sa:(sender e sn) ~keys ~get_ek:Keystore.encryption_key ~get_ak:Keystore.auth_key
    ~frame_hdr_bytes:(tc_header ~vcid ~len:(frame_len e)) ~plaintext:payload

let template ~vcid (e : Sa.entry) sn =
  let s = sender e sn in
  let sec = bytes_of_security_header ~sa:s { Sa.spi = e.config.spi; iv = s.dyn.iv; sn = s.dyn.arsn; pl = Bytes.empty } in
  Bytes.concat Bytes.empty [ tc_header ~vcid ~len:(frame_len e); sec; payload; Bytes.make e.config.mac_len '\000' ]

let minted_or_template ?(vcid = vcid) e sn =
  match protect ~keys:(ground_keys ()) ~vcid e sn with Ok (f, _) -> f | Error _ -> template ~vcid e sn

(* Whether the Recipient would still take sequence number [sn] on SPI_1, by the CryptoLib
   harness's rule: inside (last, last + window]. *)
let sn_fresh (e : Sa.entry) sn =
  let ahead = (sn - last_sn e) land sn_mask e in
  ahead >= 1 && ahead <= e.config.arsnw

let valid_frame () =
  let e = entry_of spi_1 in
  (* reuse the applied frame only while its mint context holds: the ARSN is inside the window
     and no accepted OTAR upload or Rekey changed the keys it was protected under *)
  let context_stale = !applied_gen <> !ground_gen || !applied_bind <> (e.dyn.ek_id, e.dyn.ak_id) in
  match !applied with
  | Some f when (not context_stale) && Bytes.length f >= sn_off + 4
                && sn_fresh e (int_of_be (Bytes.sub f sn_off 4)) -> Bytes.copy f
  | _ -> minted_or_template e (last_sn e + 1)

(* ProcessSecurity: the SA the frame names on the channel it arrived on, then [unprotect_frame];
   the advanced SA (replay window) is stored back. *)
let receive (frame : Bytes.t) : int * string =
  if Bytes.length frame < tc_hdr_len then (26, "FRAME_TOO_SHORT")
  else
    (* GLUE: the channel is read from the TC primary header *)
    let rx_gvcid =
      Gvcid.v ~scid:(Bytes.get_uint16_be frame 0 land 0x3FF) ~vcid:((Bytes.get_uint16_be frame 2 lsr 10) land 0x3F)
    in
    match peek_spi ~off:tc_hdr_len frame with
    | Error e -> code_of_frame_error e
    | Ok spi -> (
        match select_receive ~sa_db:!db ~gvcid:rx_gvcid ~spi with
        | Error e -> code_of_frame_error e
        | Ok sa -> (
            match
              unprotect_frame ~sa ~keys:(recipient_keys ()) ~get_ek:Keystore.decryption_key
                ~get_ak:Keystore.verify_key ~frame_hdr_len:tc_hdr_len frame
            with
            | Error e -> code_of_frame_error e
            | Ok (_, sa') -> store spi sa'; ok))

let data_plane_symbols =
  [ "APPLY_VALID"; "APPLY_NO_ACTIVE_SA"; "PROC_VALID"; "PROC_BAD_SPI"; "PROC_BAD_MAC"; "PROC_REPLAYED_SN";
    "PROC_SN_OUT_OF_WINDOW"; "PROC_TRUNCATED"; "PROC_FUTURE_SN"; "PROC_WRONG_KEYSTATE"; "PROC_SAVED";
    "PROC_SN_WINDOW_EDGE"; "PROC_SN_ZERO"; "PROC_SN_MAX"; "PROC_SN_PREVIOUS"; "CAPTURE_FRAME";
    "PROC_CAPTURED" ]

let data_plane base : int * string =
  let transmit ~vcid =
    match select_transmit ~sa_db:!db ~gvcid:(Gvcid.v ~scid ~vcid) with
    | Error e -> code_of_frame_error e
    | Ok e -> (
        match protect ~keys:(recipient_keys ()) ~vcid e (last_sn e + 1) with
        | Error err -> code_of_frame_error err
        | Ok (f, _) ->
            applied := Some f;
            applied_gen := !ground_gen;
            applied_bind := (e.dyn.ek_id, e.dyn.ak_id);
            last_applied := Some (Bytes.copy f);
            ok)
  in
  let mutate f g = g f; receive f in
  let e = entry_of spi_1 in
  match base with
  | "APPLY_VALID" -> transmit ~vcid
  | "APPLY_NO_ACTIVE_SA" -> transmit ~vcid:vcid_no_sa
  | "PROC_VALID" ->
      let f = valid_frame () in
      applied := None;
      receive f
  | "PROC_SAVED" -> (
      (* identical bytes from the last apply, retained across processing: no consumption *)
      match !last_applied with Some f -> receive (Bytes.copy f) | None -> no_frame)
  | "CAPTURE_FRAME" -> (
      (* freeze the saved bytes; later applies leave the slot untouched *)
      match !last_applied with
      | Some f ->
          captured := Some (Bytes.copy f);
          ok
      | None -> no_frame)
  | "PROC_CAPTURED" -> (
      (* the frozen bytes, unchanged; the capture stays for further deliveries *)
      match !captured with Some f -> receive (Bytes.copy f) | None -> no_frame)
  | "PROC_BAD_MAC" ->
      mutate (valid_frame ()) (fun f ->
          let i = Bytes.length f - 1 in
          Bytes.set_uint8 f i (Bytes.get_uint8 f i lxor 1))
  | "PROC_BAD_SPI" -> mutate (valid_frame ()) (fun f -> Bytes.set_uint16_be f tc_hdr_len spi_unbound_id)
  | "PROC_TRUNCATED" -> receive (Bytes.sub (valid_frame ()) 0 (tc_hdr_len + sec_hdr_len e))
  | "PROC_REPLAYED_SN" -> receive (minted_or_template e (last_sn e))
  | "PROC_SN_OUT_OF_WINDOW" -> receive (minted_or_template e (last_sn e + e.config.arsnw + 1))
  | "PROC_SN_WINDOW_EDGE" -> receive (minted_or_template e (last_sn e + e.config.arsnw))
  | "PROC_SN_ZERO" -> receive (minted_or_template e 0)
  | "PROC_SN_MAX" -> receive (minted_or_template e (sn_mask e))
  | "PROC_SN_PREVIOUS" -> receive (minted_or_template e (last_sn e - 1))
  | "PROC_FUTURE_SN" -> receive (minted_or_template e (last_sn e + future_jump))
  | "PROC_WRONG_KEYSTATE" ->
      let w = entry_of spi_wk in
      receive (minted_or_template ~vcid:vcid_wk w (last_sn w + 1))
  | _ -> (99, "UNKNOWN_DATA_PLANE_SYMBOL")

(* ---- protocol ------------------------------------------------------------------------ *)

let parse_symbol s =
  match String.index_opt s '(' with
  | None -> (s, [])
  | Some i ->
      let base = String.sub s 0 i in
      let inner = String.sub s (i + 1) (String.length s - i - 2) in
      (base, String.split_on_char ',' inner)

type directive = Sa_pdu of int | Key_pdu of int | Otar_pdu of [ `Valid | `Alt | `Bad_mac | `Bad_tlv ]

let directive_of_base = function
  | "CREATE_SA" -> Some (Sa_pdu 0x01)
  | "DELETE_SA" -> Some (Sa_pdu 0x04)
  | "SET_ARSNW" -> Some (Sa_pdu 0x05)
  | "REKEY_SA" -> Some (Sa_pdu 0x06)
  | "EXPIRE_SA" -> Some (Sa_pdu 0x09)
  | "SET_ARSN" -> Some (Sa_pdu 0x0A)
  | "START_SA" -> Some (Sa_pdu 0x0B)
  | "STOP_SA" -> Some (Sa_pdu 0x0E)
  | "OTAR" -> Some (Otar_pdu `Valid)
  | "OTAR_ALT" -> Some (Otar_pdu `Alt)
  | "OTAR_BADMAC" -> Some (Otar_pdu `Bad_mac)
  | "OTAR_BADTLV" -> Some (Otar_pdu `Bad_tlv)
  | "ACTIVATE_KEY" -> Some (Key_pdu 0x02)
  | "DEACTIVATE_KEY" -> Some (Key_pdu 0x03)
  | "DESTROY_KEY" -> Some (Key_pdu 0x06)
  | _ -> None

let step sym =
  let base, params = parse_symbol sym in
  if List.mem base data_plane_symbols then `Status (data_plane base)
  else
    match directive_of_base base with
    | None -> `Refused "symbol not implemented by this adapter"
    | Some d -> (
        (* the A5 value bindings (alphabet-d45: SET_ARSN(SPI_1, ARSN_MAX), SET_ARSNW(SPI_1, ARSNW_ONE /
        ARSNW_MAX)) override the plain symbols' zeros / 5; params are trimmed so the spelling with
        a space after the comma binds too *)
        let bind (spi, key, arsnw, arsn_max) = function
          | "SPI_1" -> Ok (spi_1_id, key, arsnw, arsn_max)
          | "SPI_UNBOUND" -> Ok (spi_unbound_id, key, arsnw, arsn_max)
          | "SPI_CTRL" -> Error "reserved carrier SPI"
          | "KEY_A" -> Ok (spi, key_a, arsnw, arsn_max)
          | "KEY_B" -> Ok (spi, key_b, arsnw, arsn_max)
          | "KEY_UNKNOWN" -> Ok (spi, key_unknown, arsnw, arsn_max)
          | "KEY_MASTER_MAX" -> Ok (spi, key_master_max, arsnw, arsn_max)
          | "KEY_RING_MAX" | "KEY_RING_OOB" -> Error "no bounded key ring"
          | "ARSNW_ONE" -> Ok (spi, key, Some 1, arsn_max)
          | "ARSNW_MAX" -> Ok (spi, key, Some 255, arsn_max)
          | "ARSN_MAX" -> Ok (spi, key, arsnw, true)
          | _ -> Error "binding not implemented"
        in
        let rec go acc = function
          | [] -> Ok acc
          | p :: rest -> (
              match bind acc (String.trim p) with
              | Ok acc -> go acc rest
              | Error e -> Error e)
        in
        match go (spi_1_id, key_a, None, false) params with
        | Error r -> `Refused r
        | Ok (spi, key_id, arsnw, arsn_max) -> (
            let arsn = if arsn_max then Bytes.make 4 '\xFF' else Bytes.make 4 '\000' in
            match d with
            | Sa_pdu pid -> `Status (send (concretize ~pid ~spi ~key_id ?arsnw ~arsn:arsn ()))
            | Key_pdu pid -> `Status (send (key_pdu ~pid ~key_id))
            | Otar_pdu v ->
                let status = send (otar_pdu v ~key_id) in
                (* the Initiator now holds the material it uploaded; every accepted upload also
                   invalidates the reusable applied frame *)
                if fst status = 0 then begin
                  Hashtbl.replace ground key_id
                    (Bytes.make key_len (if v = `Alt then otar_alt_fill else otar_fill));
                  incr ground_gen
                end;
                `Status status))

(* Key states as the CryptoLib readout numbers them: 0 Pre-activation (Pending), 1 Active,
   2 Deactivated (Deprecated), 3 Destroyed (Zeroized); -1 no key (Empty or absent). *)
let key_state kid =
  match Otar.key !otar kid with
  | None -> -1
  | Some k -> (
      match Key.state k with
      | Key.Empty -> -1
      | Pending -> 0
      | Active -> 1
      | Deprecated -> 2
      | Zeroized -> 3)

let observe () =
  let state spi =
    match Sa.find !db spi with
    | Some e -> Sa.int_of_state e.dyn.lifecycle
    | None -> -1
  in
  let sa_key =
    match Sa.find !db spi_1 with
    | Some e when Keyid.to_int e.dyn.ek_id <> 0 -> key_state (Keyid.to_int e.dyn.ek_id)
    | _ -> -1
  in
  (* D6 readout, as the CryptoLib adapter: capture occupancy, and the material a key holds as
     OTAR 0x5A (1) / OTAR_ALT 0xA6 (2) / anything else (0). *)
  let material kid =
    match Hashtbl.find_opt ground kid with
    | Some m when Bytes.length m > 0 && Bytes.get m 0 = otar_fill -> 1
    | Some m when Bytes.length m > 0 && Bytes.get m 0 = otar_alt_fill -> 2
    | _ -> 0
  in
  Printf.sprintf "FSR sa_state=%d sa_unbound_state=%d key_a=%d sa_key=%d captured=%d key_a_material=%d"
    (state spi_1) (state spi_unbound) (key_state key_a) sa_key
    (match !captured with None -> 0 | Some _ -> 1)
    (material key_a)

let respond s =
  print_string s;
  print_char '\n';
  flush stdout

(* stdin as an explicit buffer over fd 0, not In_channel: a RESET boundary may re-exec the
   process (below), and exec destroys a userspace read buffer together with any lines
   already in it. With this reader the boundary can see exactly whether input is buffered
   locally and re-exec only when the buffer is drained. *)
let read_chunk = 4096
let stdin_buf = ref (Bytes.create 256)
let stdin_len = ref 0
let stdin_pos = ref 0

let stdin_buffered () = !stdin_len - !stdin_pos

let feed () =
  if !stdin_pos > 0 then begin
    Bytes.blit !stdin_buf !stdin_pos !stdin_buf 0 (!stdin_len - !stdin_pos);
    stdin_len := !stdin_len - !stdin_pos;
    stdin_pos := 0
  end;
  if !stdin_len = Bytes.length !stdin_buf then
    stdin_buf := Bytes.extend !stdin_buf 0 read_chunk;
  let n = Unix.read Unix.stdin !stdin_buf !stdin_len (Bytes.length !stdin_buf - !stdin_len) in
  stdin_len := !stdin_len + n;
  n > 0

(* the scan is bounded by [stdin_len]: bytes past it are stale residue of earlier, longer
   lines (their line breaks included) and must never be seen as input *)
let rec next_line () =
  let rec find_nl i =
    if i >= !stdin_len then None
    else if Bytes.get !stdin_buf i = '\n' then Some i
    else find_nl (i + 1)
  in
  match find_nl !stdin_pos with
  | Some i ->
      let line = Bytes.sub_string !stdin_buf !stdin_pos (i - !stdin_pos) in
      stdin_pos := i + 1;
      Some line
  | None ->
      if feed () then next_line ()
      else if !stdin_len > !stdin_pos then begin
        let line = Bytes.sub_string !stdin_buf !stdin_pos (!stdin_len - !stdin_pos) in
        stdin_pos := !stdin_len;
        Some line
      end
      else None

(* Re-exec at a RESET boundary instead of resetting in process. The crypto path retains a
   few KiB per operation (2026-10-27 finding, NOTES.md): a learn run does ~0.5 MiB per
   query and its container reached 30 GiB in 2.5 h, OOM-bound long before its timeout. A
   fresh process IS the post-RESET state (both run [reset ()] on the same empty tables),
   exec keeps stdin/stdout (the client's pipes, not CLOEXEC), and the reply is written
   before the call, so the protocol is byte-identical; the leaked memory dies with the old
   image. Only a drained buffer may cross: the synchronous adapter client always drains it
   (it awaits every reply), a piped script never does and simply never re-execs. The env
   knob lets a probe force the boundary densely; 0 disables re-exec. *)
let exec_resets =
  try int_of_string (Sys.getenv "AUTOSDLS_EXEC_RESET_EVERY") with Not_found -> 2000
let resets_done = ref 0

let () =
  reset ();
  let rec loop () =
    match next_line () with
    | None -> ()
    | Some line ->
        let line = String.trim line in
        (match String.split_on_char ' ' line with
        | [ "HELLO" ] -> respond (Printf.sprintf "AUTOSDLS %s %s" protocol_version adapter_name)
        | [ "CAPS" ] -> respond ("CAPS " ^ String.concat " " caps)
        | [ "RESET" ] ->
            reset ();
            respond "OK";
            incr resets_done;
            if exec_resets > 0 && !resets_done >= exec_resets && stdin_buffered () = 0 then begin
              resets_done := 0;
              try Unix.execv Sys.executable_name Sys.argv with Unix.Unix_error _ -> ()
            end
        | [ "STEP" ] -> respond "ERROR STEP needs a symbol"
        | "STEP" :: sym :: _ -> (
            match step sym with
            | `Status (code, name) -> respond (Printf.sprintf "STATUS %d %s" code name)
            | `Refused r -> respond ("REFUSED " ^ r))
        | [ "OBSERVE" ] -> respond (observe ())
        | [ "QUIT" ] ->
            respond "BYE";
            exit 0
        | [ "" ] -> respond "ERROR empty request"
        | _ -> respond "ERROR unknown request");
        loop ()
  in
  loop ()
