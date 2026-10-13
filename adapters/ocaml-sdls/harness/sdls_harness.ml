(* AutoSDLS adapter harness for ocaml-sdls — implements adapter-api/PROTOCOL.md v1.

   The SUT is the library's SA management: [Ep.decode_header] + [Sa.decode] parse the EP PDU
   and [Sa.incoming] / [Sa.set_arsn] / [Sa.set_arsnw] apply it to an [Sa.t] store. ocaml-sdls
   has no Recipient-side EP dispatcher yet (lib/ep.mli, "Protocol State Machine ... not yet
   implemented"), so the few lines that route a decoded PDU to the SA it names are this
   harness's — kept minimal and marked GLUE so a finding is never attributed to them.

   Concretization is done by hand here (spec layout, EP Data Field Length in BYTES as the
   library's [Ep.codec] reads it), not with the library's own [to_*_cmd_bytes], so an
   encoder/decoder pair that agrees with itself but not with the Blue Book still shows.

   Bindings (catalogue/alphabet.txt "BINDINGS"):
     SPI_1 -> 14 on GVCID (SCID 3, VCID 4)     SPI_UNBOUND -> 60000 (no SA)
     SPI_CTRL -> REFUSED (reserved by the alphabet)
     KEY_A -> key id 1 (the library's lifecycle binds ids, it does not consult key state
              on Rekey, so KEY_B / KEY_UNKNOWN are not offered: they would learn this
              harness, not ocaml-sdls) *)

open Sdls

let adapter_name = "ocaml-sdls"
let protocol_version = "1"
let spi_1 = 14
let spi_unbound = 60000
let scid = 3
let vcid = 4
let key_a = 1

let caps =
  [ "CREATE_SA(SPI_1)"; "REKEY_SA(SPI_1,KEY_A)"; "START_SA(SPI_1)"; "STOP_SA(SPI_1)";
    "EXPIRE_SA(SPI_1)"; "DELETE_SA(SPI_1)"; "SET_ARSN(SPI_1)"; "SET_ARSNW(SPI_1)";
    "CREATE_SA(SPI_UNBOUND)" ]

(* ---- status codes: ocaml-sdls reports variants, the protocol wants an integer. This table
   is the adapter's, documented in adapter.yaml. ---------------------------------------- *)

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

(* ---- SA store ------------------------------------------------------------------------ *)

let db = ref (Sa.in_memory ())

(* GLUE: the SA a PDU addresses. An SPI with no entry is an SA that does not exist, which the
   library models as [Sa.disabled] (the Null state of fig 2-2); [Sa.incoming] decides what a
   directive does to it. *)
let entry_of spi =
  match Sa.find !db spi with Some e -> e | None -> Sa.disabled ~spi ~scid ~vcid

let reset () =
  db := Sa.in_memory ();
  (* baseline shared with the other adapters: SPI_1 exists and is Unkeyed *)
  Sa.set !db spi_1 (Sa.unkeyed ~spi:spi_1 ~scid ~vcid)

(* ---- concretization ------------------------------------------------------------------ *)

let sg_sa_mgmt = 1 (* Sa_management_ir: Initiator -> Recipient *)

let ep_pdu ~pid (data : Bytes.t) =
  let n = Bytes.length data in
  let b = Bytes.create (3 + n) in
  Bytes.set_uint8 b 0 ((sg_sa_mgmt lsl 4) lor (pid land 0xF));
  Bytes.set_uint16_be b 1 n;
  (* length in bytes: Ep.codec *)
  Bytes.blit data 0 b 3 n;
  b

let with_spi spi (rest : Bytes.t) =
  let b = Bytes.create (2 + Bytes.length rest) in
  Bytes.set_uint16_be b 0 spi;
  Bytes.blit rest 0 b 2 (Bytes.length rest);
  b

(* Create SA data after the SPI (fig 5-16): the same managed parameters as the other adapters
   — AEAD, 12-byte IV, 16-byte MAC, no SN/PL on the wire, cipher suites named with this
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

let concretize ~pid ~spi ~key_id : Bytes.t =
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
    | 0x0A -> with_spi spi (Bytes.make 4 '\000') (* Set ARSN: sn_len bytes *)
    | 0x05 ->
        let b = Bytes.create 2 in
        Bytes.set_uint16_be b 0 5;
        with_spi spi b (* Set ARSN window: 16-bit *)
    | _ -> with_spi spi Bytes.empty (* Stop, Expire, Delete *)
  in
  ep_pdu ~pid data

(* ---- dispatch (the SUT boundary) ------------------------------------------------------ *)

let keyid_of_bytes = function
  | Some b when Bytes.length b = 2 -> Keyid.of_int (Bytes.get_uint16_be b 0)
  | _ -> None

let store spi (e : Sa.entry) = Sa.set !db spi e

let apply (pdu : Sa.pdu) : int * string =
  let ok = (0, "OK") in
  let mgmt spi r = match r with Ok e -> store spi e; ok | Error m -> code_of_mgmt_error m in
  match pdu with
  | Create c -> mgmt c.spi (Sa.incoming (entry_of c.spi) Sa.Directive.Create)
  | Delete c -> mgmt c.spi (Sa.incoming (entry_of c.spi) Sa.Directive.Delete)
  | Start c -> mgmt c.spi (Sa.incoming (entry_of c.spi) Sa.Directive.Start)
  | Stop c -> mgmt c.spi (Sa.incoming (entry_of c.spi) Sa.Directive.Stop)
  | Expire c -> mgmt c.spi (Sa.incoming (entry_of c.spi) Sa.Directive.Expire)
  | Rekey c ->
      let e = entry_of c.spi in
      (* GLUE: an absent optional key id keeps the bound one *)
      let ek_id = Option.value (keyid_of_bytes c.new_enc_key_id) ~default:e.dyn.ek_id in
      let ak_id = Option.value (keyid_of_bytes c.new_auth_key_id) ~default:e.dyn.ak_id in
      mgmt c.spi (Sa.incoming e (Sa.Directive.rekey ~ek_id ~ak_id ()))
  | Set_arsn c -> mgmt c.spi (Sa.set_arsn ~arsn:c.arsn (entry_of c.spi))
  | Set_arsnw c -> mgmt c.spi (Sa.set_arsnw ~arsnw:c.arsnw (entry_of c.spi))
  | Read_arsn_cmd _ | Read_arsn_reply _ | Status_cmd _ | Status_reply _ -> (17, "NOT_A_DIRECTIVE")

let send (wire : Bytes.t) : int * string =
  match Ep.decode_header wire 0 with
  | Error `Truncated -> (10, "EP_TRUNCATED")
  | Error `Invalid_sg -> (11, "EP_INVALID_SERVICE_GROUP")
  | Ok hdr -> (
      let data = Bytesrw.Bytes.Slice.to_bytes hdr.data in
      (* GLUE: the managed lengths [Sa.decode] needs come from the addressed SA's config *)
      let spi = if Bytes.length data >= 2 then Bytes.get_uint16_be data 0 else spi_1 in
      let cfg = (entry_of spi).config in
      match
        Sa.decode ~sn_len:cfg.sn_len ~new_enc_key_id_len:(Some 2) ~new_auth_key_id_len:(Some 2)
          ~new_arsn_len:cfg.sn_len ~new_iv_len:(Some cfg.iv_len) hdr data
      with
      | Error e -> code_of_dispatch_error e
      | Ok pdu -> apply pdu)

(* ---- protocol ------------------------------------------------------------------------ *)

let parse_symbol s =
  match String.index_opt s '(' with
  | None -> (s, [])
  | Some i ->
      let base = String.sub s 0 i in
      let inner = String.sub s (i + 1) (String.length s - i - 2) in
      (base, String.split_on_char ',' inner)

let pid_of_base = function
  | "CREATE_SA" -> Some 0x01
  | "DELETE_SA" -> Some 0x04
  | "SET_ARSNW" -> Some 0x05
  | "REKEY_SA" -> Some 0x06
  | "EXPIRE_SA" -> Some 0x09
  | "SET_ARSN" -> Some 0x0A
  | "START_SA" -> Some 0x0B
  | "STOP_SA" -> Some 0x0E
  | _ -> None

let step sym =
  let base, params = parse_symbol sym in
  match pid_of_base base with
  | None -> `Refused "symbol not implemented by this adapter"
  | Some pid -> (
      let bind (spi, key) = function
        | "SPI_1" -> Ok (spi_1, key)
        | "SPI_UNBOUND" -> Ok (spi_unbound, key)
        | "SPI_CTRL" -> Error "reserved carrier SPI"
        | "KEY_A" -> Ok (spi, key_a)
        | _ -> Error "binding not implemented"
      in
      let rec go acc = function
        | [] -> Ok acc
        | p :: rest -> ( match bind acc p with Ok acc -> go acc rest | Error e -> Error e)
      in
      match go (spi_1, key_a) params with
      | Error r -> `Refused r
      | Ok (spi, key_id) -> `Status (send (concretize ~pid ~spi ~key_id)))

let observe () =
  let state spi =
    match Sa.find !db spi with
    | Some e -> Sa.int_of_state e.dyn.lifecycle
    | None -> -1
  in
  Printf.sprintf "FSR sa_state=%d sa_unbound_state=%d" (state spi_1) (state spi_unbound)

let respond s =
  print_string s;
  print_char '\n';
  flush stdout

let () =
  reset ();
  let rec loop () =
    match In_channel.input_line stdin with
    | None -> ()
    | Some line ->
        let line = String.trim line in
        (match String.split_on_char ' ' line with
        | [ "HELLO" ] -> respond (Printf.sprintf "AUTOSDLS %s %s" protocol_version adapter_name)
        | [ "CAPS" ] -> respond ("CAPS " ^ String.concat " " caps)
        | [ "RESET" ] ->
            reset ();
            respond "OK"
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
