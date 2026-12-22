;; Harambee KV process, compiled to WebAssembly.
;;
;; This is the Phase-8 "real compiled module" behind the SCP VM interface:
;; identical state + message always yields identical outputs, diff, and keys,
;; so child verifiers can re-execute it deterministically.
;;
;; ABI:
;;   env.hb_get(key_ptr, key_len, out_ptr) -> value_len | 0xFFFFFFFF (missing)
;;   alloc(size) -> ptr                      bump allocator
;;   reset()                                 resets the bump allocator
;;   exec(input_ptr, input_len) -> (out_ptr, out_len)   multi-value result
;;
;; exec input is the raw message data, e.g. "set a=1", "get a", "incr n".
;;
;; exec result buffer:
;;   u32 err_len, err_bytes                        (err_len = 0 on success)
;;   u32 outputs_len, outputs_bytes
;;   u32 diff_count, then per entry: u32 key_len key u32 val_len val
;;   u32 reads_count,  then per entry: u32 len bytes
;;   u32 writes_count, then per entry: u32 len bytes
;;
;; Memory layout (3 pages = 192 KiB):
;;   [0 .. 2048)        hb_get value buffer (host writes here)
;;   [2048 .. 4096)     itoa scratch
;;   [8192 ..)          bump-allocated input and result buffers
;;   [16384 ..)         string literals (data segment)
(module
  (import "env" "hb_get" (func $hb_get (param i32 i32 i32) (result i32)))

  (memory (export "memory") 3)

  ;; Heap starts above the literals (16384..) so large inputs never clobber
  ;; the action strings; 3 pages give headroom for a 64 KiB input + result.
  (global $heap (mut i32) (i32.const 32768))
  (global $res (mut i32) (i32.const 0))
  (global $res_pos (mut i32) (i32.const 0))
  (global $itoa_ptr (mut i32) (i32.const 0))
  (global $itoa_len (mut i32) (i32.const 0))

  (data (i32.const 16384) "set")                          ;; 3
  (data (i32.const 16388) "get")                          ;; 3
  (data (i32.const 16392) "incr")                         ;; 4
  (data (i32.const 16396) "ok")                           ;; 2
  (data (i32.const 16400) "<nil>")                        ;; 5
  (data (i32.const 16408) "unknown action")               ;; 14
  (data (i32.const 16432) "kv: set requires key=value")   ;; 26
  (data (i32.const 16464) "kv: get requires a key")       ;; 22
  (data (i32.const 16496) "kv: incr requires a key")      ;; 23
  (data (i32.const 16528) "kv: value too large")          ;; 19

  (func $alloc (export "alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $size)))
    (local.get $ptr)
  )

  (func $reset (export "reset")
    (global.set $heap (i32.const 32768))
  )

  (func $write_u32 (param $dst i32) (param $val i32)
    (i32.store8 (local.get $dst) (i32.and (local.get $val) (i32.const 255)))
    (i32.store8 (i32.add (local.get $dst) (i32.const 1)) (i32.and (i32.shr_u (local.get $val) (i32.const 8)) (i32.const 255)))
    (i32.store8 (i32.add (local.get $dst) (i32.const 2)) (i32.and (i32.shr_u (local.get $val) (i32.const 16)) (i32.const 255)))
    (i32.store8 (i32.add (local.get $dst) (i32.const 3)) (i32.and (i32.shr_u (local.get $val) (i32.const 24)) (i32.const 255)))
  )

  (func $mem_copy (param $dst i32) (param $src i32) (param $len i32)
    (local $i i32)
    (block $done
      (loop $l
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8 (i32.add (local.get $dst) (local.get $i))
          (i32.load8_u (i32.add (local.get $src) (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $l)
      )
    )
  )

  (func $find_char (param $ptr i32) (param $len i32) (param $c i32) (result i32)
    (local $i i32)
    (block $done
      (loop $l
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (if (i32.eq (i32.load8_u (i32.add (local.get $ptr) (local.get $i))) (local.get $c))
          (then (return (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $l)
      )
    )
    (i32.const -1)
  )

  (func $str_eq (param $p1 i32) (param $l1 i32) (param $p2 i32) (param $l2 i32) (result i32)
    (local $i i32)
    (if (i32.ne (local.get $l1) (local.get $l2)) (then (return (i32.const 0))))
    (block $done
      (loop $l
        (br_if $done (i32.ge_u (local.get $i) (local.get $l1)))
        (if (i32.ne (i32.load8_u (i32.add (local.get $p1) (local.get $i)))
                    (i32.load8_u (i32.add (local.get $p2) (local.get $i))))
          (then (return (i32.const 0))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $l)
      )
    )
    (i32.const 1)
  )

  (func $parse_i64 (param $ptr i32) (param $len i32) (result i64)
    (local $i i32)
    (local $v i64)
    (block $done
      (loop $l
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (local.set $v (i64.add (i64.mul (local.get $v) (i64.const 10))
          (i64.extend_i32_u (i32.sub (i32.load8_u (i32.add (local.get $ptr) (local.get $i))) (i32.const 48)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $l)
      )
    )
    (local.get $v)
  )

  ;; itoa64 writes the decimal digits of v into [2048..) then reverses them in
  ;; place; the result is exposed via $itoa_ptr/$itoa_len.
  (func $itoa64 (param $v i64)
    (local $i i32)
    (local $lo i32)
    (local $hi i32)
    (local $tmp i32)
    (local.set $i (i32.const 0))
    (if (i64.eqz (local.get $v))
      (then
        (i32.store8 (i32.add (i32.const 2048) (local.get $i)) (i32.const 48))
        (local.set $i (i32.add (local.get $i) (i32.const 1))))
      (else
        (block $done
          (loop $l
            (br_if $done (i64.eqz (local.get $v)))
            (i32.store8 (i32.add (i32.const 2048) (local.get $i))
              (i32.add (i32.const 48) (i32.wrap_i64 (i64.rem_u (local.get $v) (i64.const 10)))))
            (local.set $v (i64.div_u (local.get $v) (i64.const 10)))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $l)
          )
        )))
    (local.set $lo (i32.const 0))
    (local.set $hi (i32.sub (local.get $i) (i32.const 1)))
    (block $rev_done
      (loop $rev
        (br_if $rev_done (i32.ge_u (local.get $lo) (local.get $hi)))
        (local.set $tmp (i32.load8_u (i32.add (i32.const 2048) (local.get $lo))))
        (i32.store8 (i32.add (i32.const 2048) (local.get $lo))
          (i32.load8_u (i32.add (i32.const 2048) (local.get $hi))))
        (i32.store8 (i32.add (i32.const 2048) (local.get $hi)) (local.get $tmp))
        (local.set $lo (i32.add (local.get $lo) (i32.const 1)))
        (local.set $hi (i32.sub (local.get $hi) (i32.const 1)))
        (br $rev)
      )
    )
    (global.set $itoa_ptr (i32.const 2048))
    (global.set $itoa_len (local.get $i))
  )

  ;; ==== result builder ====
  (func $res_u32 (param $v i32)
    (call $write_u32 (global.get $res_pos) (local.get $v))
    (global.set $res_pos (i32.add (global.get $res_pos) (i32.const 4)))
  )

  (func $res_bytes (param $p i32) (param $l i32)
    (call $mem_copy (global.get $res_pos) (local.get $p) (local.get $l))
    (global.set $res_pos (i32.add (global.get $res_pos) (local.get $l)))
  )

  (func $res_str (param $p i32) (param $l i32)
    (call $res_u32 (local.get $l))
    (call $res_bytes (local.get $p) (local.get $l))
  )

  ;; ==== exec ====
  (func $exec (export "exec") (param $in_ptr i32) (param $in_len i32) (result i32 i32)
    (local $space i32)
    (local $action_len i32)
    (local $eq i32)
    (local $key_ptr i32)
    (local $key_len i32)
    (local $val_ptr i32)
    (local $val_len i32)
    (local $vlen i32)
    (local $cur i64)
    (local $out_len i32)

    (global.set $res (call $alloc (i32.const 4096)))
    (global.set $res_pos (global.get $res))

    ;; action = bytes before the first space
    (local.set $space (call $find_char (local.get $in_ptr) (local.get $in_len) (i32.const 32)))
    (if (i32.lt_s (local.get $space) (i32.const 0))
      (then (local.set $action_len (local.get $in_len)))
      (else (local.set $action_len (local.get $space))))

    (if (call $str_eq (local.get $in_ptr) (local.get $action_len) (i32.const 16384) (i32.const 3))
      (then
        ;; "set <key>=<value>"
        (if (i32.ge_u (i32.add (local.get $action_len) (i32.const 1)) (local.get $in_len))
          (then
            (call $res_u32 (i32.const 26))
            (call $res_bytes (i32.const 16432) (i32.const 26)))
          (else
            (local.set $key_ptr (i32.add (local.get $in_ptr) (i32.add (local.get $action_len) (i32.const 1))))
            (local.set $key_len (i32.sub (local.get $in_len) (i32.add (local.get $action_len) (i32.const 1))))
            (local.set $eq (call $find_char (local.get $key_ptr) (local.get $key_len) (i32.const 61)))
            (if (i32.lt_s (local.get $eq) (i32.const 0))
              (then
                (call $res_u32 (i32.const 26))
                (call $res_bytes (i32.const 16432) (i32.const 26)))
              (else
                (local.set $val_ptr (i32.add (local.get $key_ptr) (i32.add (local.get $eq) (i32.const 1))))
                (local.set $val_len (i32.sub (local.get $key_len) (i32.add (local.get $eq) (i32.const 1))))
                (local.set $key_len (local.get $eq))
                (call $res_u32 (i32.const 0))                          ;; err_len = 0
                (call $res_str (i32.const 16396) (i32.const 2))        ;; outputs "ok"
                (call $res_u32 (i32.const 1))                          ;; diff_count
                (call $res_str (local.get $key_ptr) (local.get $key_len))
                (call $res_str (local.get $val_ptr) (local.get $val_len))
                (call $res_u32 (i32.const 0))                          ;; reads_count
                (call $res_u32 (i32.const 1))                          ;; writes_count
                (call $res_str (local.get $key_ptr) (local.get $key_len))
              )))))
      (else
        (if (call $str_eq (local.get $in_ptr) (local.get $action_len) (i32.const 16388) (i32.const 3))
          (then
            ;; "get <key>"
            (if (i32.ge_u (i32.add (local.get $action_len) (i32.const 1)) (local.get $in_len))
              (then
                (call $res_u32 (i32.const 22))
                (call $res_bytes (i32.const 16464) (i32.const 22)))
              (else
                (local.set $key_ptr (i32.add (local.get $in_ptr) (i32.add (local.get $action_len) (i32.const 1))))
                (local.set $key_len (i32.sub (local.get $in_len) (i32.add (local.get $action_len) (i32.const 1))))
                (local.set $vlen (call $hb_get (local.get $key_ptr) (local.get $key_len) (i32.const 0)))
                (if (i32.eq (local.get $vlen) (i32.const -1))
                  (then
                    (call $res_u32 (i32.const 0))                      ;; err_len = 0
                    (call $res_str (i32.const 16400) (i32.const 5))    ;; outputs "<nil>"
                    (call $res_u32 (i32.const 0))                      ;; diff_count
                    (call $res_u32 (i32.const 1))                      ;; reads_count
                    (call $res_str (local.get $key_ptr) (local.get $key_len))
                    (call $res_u32 (i32.const 0)))                     ;; writes_count
                  (else
                    (if (i32.gt_u (local.get $vlen) (i32.const 2048))
                      (then
                        (call $res_u32 (i32.const 19))
                        (call $res_bytes (i32.const 16528) (i32.const 19)))
                      (else
                        (call $res_u32 (i32.const 0))                  ;; err_len = 0
                        (call $res_str (i32.const 0) (local.get $vlen)) ;; outputs = value
                        (call $res_u32 (i32.const 0))                  ;; diff_count
                        (call $res_u32 (i32.const 1))                  ;; reads_count
                        (call $res_str (local.get $key_ptr) (local.get $key_len))
                        (call $res_u32 (i32.const 0)))))))))           ;; writes_count
          (else
            (if (call $str_eq (local.get $in_ptr) (local.get $action_len) (i32.const 16392) (i32.const 4))
              (then
                ;; "incr <key>"
                (if (i32.ge_u (i32.add (local.get $action_len) (i32.const 1)) (local.get $in_len))
                  (then
                    (call $res_u32 (i32.const 23))
                    (call $res_bytes (i32.const 16496) (i32.const 23)))
                  (else
                    (local.set $key_ptr (i32.add (local.get $in_ptr) (i32.add (local.get $action_len) (i32.const 1))))
                    (local.set $key_len (i32.sub (local.get $in_len) (i32.add (local.get $action_len) (i32.const 1))))
                    (local.set $vlen (call $hb_get (local.get $key_ptr) (local.get $key_len) (i32.const 0)))
                    (if (i32.eq (local.get $vlen) (i32.const -1))
                      (then (local.set $cur (i64.const 0)))                  (else
                    (if (i32.gt_u (local.get $vlen) (i32.const 2048))
                      (then
                        (call $res_u32 (i32.const 19))
                        (call $res_bytes (i32.const 16528) (i32.const 19)))
                          (else
                            (local.set $cur (call $parse_i64 (i32.const 0) (local.get $vlen)))))))
                    ;; Skip the success body only when the too-large error was
                    ;; actually written: the missing marker (-1) must NOT skip.
                    (if (i32.and (i32.ne (local.get $vlen) (i32.const -1))
                                 (i32.gt_u (local.get $vlen) (i32.const 2048)))
                      (then)
                      (else
                        (local.set $cur (i64.add (local.get $cur) (i64.const 1)))
                        (call $itoa64 (local.get $cur))
                        (call $res_u32 (i32.const 0))                  ;; err_len = 0
                        (call $res_str (global.get $itoa_ptr) (global.get $itoa_len)) ;; outputs
                        (call $res_u32 (i32.const 1))                  ;; diff_count
                        (call $res_str (local.get $key_ptr) (local.get $key_len))
                        (call $res_str (global.get $itoa_ptr) (global.get $itoa_len))
                        (call $res_u32 (i32.const 1))                  ;; reads_count
                        (call $res_str (local.get $key_ptr) (local.get $key_len))
                        (call $res_u32 (i32.const 1))                  ;; writes_count
                        (call $res_str (local.get $key_ptr) (local.get $key_len))
                      )))))
              (else
                (call $res_u32 (i32.const 14))                         ;; err_len
                (call $res_bytes (i32.const 16408) (i32.const 14))     ;; "unknown action"
              )))
        ))
    )

    (local.set $out_len (i32.sub (global.get $res_pos) (global.get $res)))
    (global.get $res)
    (local.get $out_len)
  )
)
