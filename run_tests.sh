#!/bin/bash
# Test suite for encutil. Run: ./run_tests.sh  (or make test)
cd "$(dirname "$0")"
E=./encutil
T=testdata
PW='correct horse battery staple'
ITERS=20000       # low count keeps the suite fast; default (600k) is tested separately
pass=0; fail=0

ok()   { echo "  PASS: $1"; pass=$((pass+1)); }
bad()  { echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ if [ "$1" -eq 0 ]; then ok "$2"; else bad "$2"; fi; }

rm -rf $T; mkdir -p $T
head -c 100000 /dev/urandom > $T/binary.bin          # binary input
printf 'The quick brown fox jumps over the lazy dog.\nLine 2 with UTF-8: héllo wörld ✓\n' > $T/text.txt
: > $T/empty.bin                                     # zero-length input
head -c 4096 /dev/urandom > $T/block.bin             # exact multiple of 16 (padding edge case)

echo "== 1. Round trips: every cipher/mode/hash combination, binary and text =="
for combo in "aes128 cbc sha256" "aes128 cbc sha512" "aes256 cbc sha256" "aes256 cbc sha512" \
             "3des cbc sha256"   "3des cbc sha512"   "aes128 gcm sha256" "aes128 gcm sha512" \
             "aes256 gcm sha256" "aes256 gcm sha512"; do
  set -- $combo
  for f in binary.bin text.txt empty.bin block.bin; do
    o=$T/$f.$1-$2-$3
    $E encrypt -in $T/$f -out $o.enc -c $1 -m $2 -H $3 -i $ITERS -p "$PW" 2>/dev/null &&
    $E decrypt -in $o.enc -out $o.dec -p "$PW" 2>/dev/null &&
    cmp -s $T/$f $o.dec
    check $? "$1/$2/$3 round trip of $f"
  done
done

echo "== 2. Text given on the command line, decrypted to stdout =="
$E encrypt -text 'hello, world' -out $T/cli.enc -c aes256 -m cbc -H sha256 -i $ITERS -p "$PW" 2>/dev/null
[ "$($E decrypt -in $T/cli.enc -out - -p "$PW" 2>/dev/null)" = "hello, world" ]
check $? "-text round trip via stdout"

echo "== 3. stdin -> stdout pipe =="
res=$(cat $T/text.txt | $E encrypt -in - -m gcm -i $ITERS -p "$PW" | $E decrypt -in - -p "$PW" 2>/dev/null)
[ "$res" = "$(cat $T/text.txt)" ]
check $? "stdin/stdout streaming round trip (text)"
# Bytes that Windows text-mode stdio would mangle: LF (0x0a), CR (0x0d), Ctrl-Z (0x1a)
printf 'A\nB\r\nC\x1aD\x00E\n\x1a\x1a' > $T/nasty.bin
cat $T/binary.bin >> $T/nasty.bin
cat $T/nasty.bin | $E encrypt -in - -m cbc -i $ITERS -p "$PW" | $E decrypt -in - -p "$PW" > $T/nasty.dec 2>/dev/null
cmp -s $T/nasty.bin $T/nasty.dec
check $? "stdin/stdout round trip of binary with LF/CR/0x1A/NUL bytes"

echo "== 4. Wrong password must fail and produce no output =="
for m in cbc gcm; do
  rm -f $T/wp.$m.dec
  $E encrypt -in $T/text.txt -out $T/wp.$m.enc -m $m -i $ITERS -p "$PW" 2>/dev/null
  $E decrypt -in $T/wp.$m.enc -out $T/wp.$m.dec -p 'wrong password' 2>$T/wp.$m.err
  rc=$?
  [ $rc -ne 0 ] && [ ! -e $T/wp.$m.dec ]; check $? "$m: wrong password rejected (rc=$rc), no output written"
  echo "      stderr: $(head -1 $T/wp.$m.err)"
done

echo "== 5. Tamper detection (HMAC / GCM tag) - decrypt must refuse =="
# File layout:  header(24) | salt | TAG (HMAC or GCM tag) | IV | ciphertext
# Offsets are computed from the length bytes in the header, not hard-coded.
byte_at() { od -An -tu1 -j$2 -N1 "$1" | tr -d ' \n'; }           # $1=file $2=offset -> decimal
slice()   { tail -c +$(($2+1)) "$1" | head -c $3; }               # $1=file $2=offset $3=length
hexof()   { od -An -v -tx1 | tr -d ' \n'; }
layout() {  # sets SALT_OFF TAG_OFF IV_OFF CT_OFF and lengths for file $1
  SALT_LEN=$(byte_at $1 12); IV_LEN=$(byte_at $1 13); TAG_LEN=$(byte_at $1 14)
  SALT_OFF=24; TAG_OFF=$((SALT_OFF+SALT_LEN)); IV_OFF=$((TAG_OFF+TAG_LEN)); CT_OFF=$((IV_OFF+IV_LEN))
  FILE_LEN=$(wc -c < $1); CT_LEN=$((FILE_LEN-CT_OFF))
}
tamper() {  # $1=file $2=byte offset $3=label   (XORs the byte with 0xff so it always changes)
  cp $1 $T/tampered.enc
  local old=$(byte_at $1 $2)
  printf "\\x$(printf %02x $((old ^ 255)))" | dd of=$T/tampered.enc bs=1 seek=$2 conv=notrunc 2>/dev/null
  rm -f $T/tampered.dec
  $E decrypt -in $T/tampered.enc -out $T/tampered.dec -p "$PW" 2>$T/tampered.err
  rc=$?
  [ $rc -ne 0 ] && [ ! -e $T/tampered.dec ] && ! cmp -s $1 $T/tampered.enc; check $? "$3 (offset $2) -> rejected"
  echo "      stderr: $(head -1 $T/tampered.err)"
}
$E encrypt -in $T/text.txt -out $T/cbc.enc -c aes256 -m cbc -H sha256 -i $ITERS -p "$PW" 2>/dev/null
$E encrypt -in $T/text.txt -out $T/gcm.enc -c aes256 -m gcm -H sha256 -i $ITERS -p "$PW" 2>/dev/null
layout $T/cbc.enc
echo "      CBC-HMAC file: header[0..23] salt[$SALT_OFF..$((TAG_OFF-1))] HMAC[$TAG_OFF..$((IV_OFF-1))] IV[$IV_OFF..$((CT_OFF-1))] ciphertext[$CT_OFF..$((FILE_LEN-1))]"
tamper $T/cbc.enc 11              "CBC-HMAC: flip byte in header (iteration count)"
tamper $T/cbc.enc $((SALT_OFF+6)) "CBC-HMAC: flip byte in salt"
tamper $T/cbc.enc $TAG_OFF        "CBC-HMAC: flip first byte of HMAC"
tamper $T/cbc.enc $((IV_OFF-1))   "CBC-HMAC: flip last byte of HMAC"
tamper $T/cbc.enc $IV_OFF         "CBC-HMAC: flip first byte of IV"
tamper $T/cbc.enc $((CT_OFF-1))   "CBC-HMAC: flip last byte of IV"
tamper $T/cbc.enc $CT_OFF         "CBC-HMAC: flip first byte of ciphertext"
tamper $T/cbc.enc $((FILE_LEN-1)) "CBC-HMAC: flip last byte of ciphertext"
layout $T/gcm.enc
echo "      GCM file:      header[0..23] salt[$SALT_OFF..$((TAG_OFF-1))] tag[$TAG_OFF..$((IV_OFF-1))] IV[$IV_OFF..$((CT_OFF-1))] ciphertext[$CT_OFF..$((FILE_LEN-1))]"
tamper $T/gcm.enc $((SALT_OFF+6)) "GCM: flip byte in salt (AAD)"
tamper $T/gcm.enc $TAG_OFF        "GCM: flip first byte of tag"
tamper $T/gcm.enc $((IV_OFF-1))   "GCM: flip last byte of tag"
tamper $T/gcm.enc $IV_OFF         "GCM: flip first byte of IV"
tamper $T/gcm.enc $CT_OFF         "GCM: flip first byte of ciphertext"
tamper $T/gcm.enc $((FILE_LEN-1)) "GCM: flip last byte of ciphertext"
head -c $((FILE_LEN-5)) $T/gcm.enc > $T/trunc.enc
$E decrypt -in $T/trunc.enc -out $T/trunc.dec -p "$PW" 2>$T/trunc.err; [ $? -ne 0 ]
check $? "truncated file rejected"; echo "      stderr: $(head -1 $T/trunc.err)"
cat $T/gcm.enc <(printf 'extra') > $T/long.enc
$E decrypt -in $T/long.enc -out $T/long.dec -p "$PW" 2>/dev/null; [ $? -ne 0 ]
check $? "file with trailing garbage rejected"

echo "== 5b. Independent check of the layout: metadata | HMAC | IV | ciphertext =="
# Re-derive the keys, recompute the HMAC and decrypt using only the openssl
# command-line tool and the byte ranges above. If encutil put any field in a
# different place, the HMAC would not match and the decryption would fail.
if openssl kdf -keylen 4 -kdfopt digest:SHA256 -kdfopt pass:x -kdfopt salt:y -kdfopt iter:1 PBKDF2 >/dev/null 2>&1; then
  for spec in "aes256 sha256 32 32 aes-256-cbc" "aes128 sha512 16 64 aes-128-cbc" "3des sha256 24 32 des-ede3-cbc"; do
    set -- $spec; c=$1; h=$2; kelen=$3; hlen=$4; ossl=$5
    f=$T/layout-$c-$h.enc
    $E encrypt -in $T/text.txt -out $f -c $c -m cbc -H $h -i $ITERS -p "$PW" 2>/dev/null
    layout $f
    [ $TAG_LEN -eq $hlen ] && [ $SALT_LEN -eq 16 ] && [ $((CT_LEN % 8)) -eq 0 ]
    check $? "$c/$h: header lengths sane (salt=$SALT_LEN hmac=$TAG_LEN iv=$IV_LEN ct=$CT_LEN)"
    salt=$(slice $f $SALT_OFF $SALT_LEN | hexof)
    iv=$(slice $f $IV_OFF $IV_LEN | hexof)
    stored=$(slice $f $TAG_OFF $TAG_LEN | hexof)
    kdf() { openssl kdf -keylen $1 -kdfopt digest:$h "${@:2}" PBKDF2 | tr -d ':\n' | tr 'A-F' 'a-f'; }
    km=$(kdf $hlen  -kdfopt "pass:$PW" -kdfopt hexsalt:$salt -kdfopt iter:$ITERS)
    ke=$(kdf $kelen -kdfopt hexpass:$km -kdfopt salt:encutil-enc-key-v1 -kdfopt iter:1)
    kh=$(kdf $hlen  -kdfopt hexpass:$km -kdfopt salt:encutil-mac-key-v1 -kdfopt iter:1)
    # HMAC input = metadata (header|salt) followed by IV|ciphertext, skipping the HMAC field
    calc=$( { head -c $TAG_OFF $f; tail -c +$((IV_OFF+1)) $f; } | openssl mac -digest $h -macopt hexkey:$kh HMAC | tr -d '\n' | tr 'A-F' 'a-f')
    [ -n "$calc" ] && [ "$calc" = "$stored" ]
    check $? "$c/$h: bytes [$TAG_OFF..$((IV_OFF-1))] equal HMAC(Kh, metadata | IV | ciphertext) computed by openssl"
    slice $f $CT_OFF $CT_LEN | openssl enc -d -$ossl -K $ke -iv $iv > $T/layout.dec 2>/dev/null
    cmp -s $T/layout.dec $T/text.txt
    check $? "$c/$h: openssl decrypts bytes [$CT_OFF..end] with IV from [$IV_OFF..$((CT_OFF-1))] to the original plaintext"
  done
  echo "      HMAC stored in file : $stored"
  echo "      HMAC from openssl   : $calc"
else
  echo "  (skipped: this openssl has no 'kdf' command)"
fi

echo "== 5c. Independent check of GCM: key derivation, field positions and tag =="
# GCM derives one key: Ke = PBKDF2(password, salt, iterations, hash).
# Check 1 (openssl only): GCM encrypts with AES in counter mode starting at IV || 00000002,
#   so plain AES-CTR with the re-derived key must turn the ciphertext back into the plaintext.
# Check 2 (python3 'cryptography', skipped if missing): a second AES-GCM implementation must
#   accept the tag with AAD = header | salt and return the plaintext.
if openssl kdf -keylen 4 -kdfopt digest:SHA256 -kdfopt pass:x -kdfopt salt:y -kdfopt iter:1 PBKDF2 >/dev/null 2>&1; then
  HAVE_PYGCM=0
  python3 -c "from cryptography.hazmat.primitives.ciphers.aead import AESGCM" 2>/dev/null && HAVE_PYGCM=1
  for spec in "aes256 sha256 32 aes-256-ctr" "aes128 sha512 16 aes-128-ctr" "aes256 sha512 32 aes-256-ctr"; do
    set -- $spec; c=$1; h=$2; kelen=$3; ctr=$4
    f=$T/gcmcheck-$c-$h.enc
    $E encrypt -in $T/text.txt -out $f -c $c -m gcm -H $h -i $ITERS -p "$PW" 2>/dev/null
    layout $f
    [ $SALT_LEN -eq 16 ] && [ $TAG_LEN -eq 16 ] && [ $IV_LEN -eq 12 ] && [ $CT_LEN -eq $(wc -c < $T/text.txt) ]
    check $? "$c/gcm/$h: header lengths sane (salt=$SALT_LEN tag=$TAG_LEN iv=$IV_LEN ct=$CT_LEN = plaintext length)"
    salt=$(slice $f $SALT_OFF $SALT_LEN | hexof)
    iv=$(slice $f $IV_OFF $IV_LEN | hexof)
    tag=$(slice $f $TAG_OFF $TAG_LEN | hexof)
    ke=$(openssl kdf -keylen $kelen -kdfopt digest:$h -kdfopt "pass:$PW" -kdfopt hexsalt:$salt -kdfopt iter:$ITERS PBKDF2 | tr -d ':\n' | tr 'A-F' 'a-f')
    slice $f $CT_OFF $CT_LEN | openssl enc -d -$ctr -K $ke -iv ${iv}00000002 > $T/gcmcheck.dec 2>/dev/null
    cmp -s $T/gcmcheck.dec $T/text.txt
    check $? "$c/gcm/$h: Ke = PBKDF2(password, salt) re-derived by openssl decrypts bytes [$CT_OFF..end] (AES-CTR from IV at [$IV_OFF..$((CT_OFF-1))])"
    if [ $HAVE_PYGCM -eq 1 ]; then
      python3 - "$f" "$ke" $TAG_OFF $IV_OFF $CT_OFF "$T/text.txt" <<'PY'
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
path, key, tag_off, iv_off, ct_off, plain = sys.argv[1], bytes.fromhex(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
d = open(path, 'rb').read()
aad, tag, iv, ct = d[:tag_off], d[tag_off:iv_off], d[iv_off:ct_off], d[ct_off:]
try:
    out = AESGCM(key).decrypt(iv, ct + tag, aad)      # raises if the tag does not verify
except Exception:
    sys.exit(1)
sys.exit(0 if out == open(plain, 'rb').read() else 1)
PY
      check $? "$c/gcm/$h: python AES-GCM accepts tag at [$TAG_OFF..$((IV_OFF-1))] with AAD = header | salt and returns the plaintext"
    fi
  done
  echo "      Ke from openssl     : $ke"
  echo "      GCM tag in file     : $tag"
  [ $HAVE_PYGCM -eq 1 ] || echo "  SKIP: python3 'cryptography' not installed; tag not cross-checked (sudo apt install python3-cryptography)"
else
  echo "  (skipped: this openssl has no 'kdf' command)"
fi

echo "== 6. Metadata is preserved in the header (info) =="
$E encrypt -in $T/text.txt -out $T/meta.enc -c 3des -m cbc -H sha512 -i 123456 -p "$PW" 2>/dev/null
$E info -in $T/meta.enc > $T/meta.txt
grep -q '3DES' $T/meta.txt && grep -q 'SHA512' $T/meta.txt && grep -q 'iterations     : 123456' $T/meta.txt \
  && grep -q 'iv_len         : 8 ' $T/meta.txt && grep -q 'tag_len        : 64 ' $T/meta.txt \
  && grep -q 'format version : 1' $T/meta.txt \
  && grep -q 'salt\[24..39\] tag\[40..103\] iv\[104..111\] ciphertext\[112..' $T/meta.txt
check $? "header carries version/cipher/hash/iterations/lengths; layout is salt, tag, IV, ciphertext"
sed 's/^/      /' $T/meta.txt

echo "== 7. Randomised salt/IV: same plaintext+password gives different ciphertext =="
$E encrypt -text 'same' -out $T/r1.enc -i $ITERS -p "$PW" 2>/dev/null
$E encrypt -text 'same' -out $T/r2.enc -i $ITERS -p "$PW" 2>/dev/null
! cmp -s $T/r1.enc $T/r2.enc; check $? "two encryptions differ"

echo "== 8. Hashing matches coreutils =="
[ "$($E hash -in $T/binary.bin -H sha256)" = "$(sha256sum $T/binary.bin | cut -d' ' -f1)" ]; check $? "sha256 file"
[ "$($E hash -in $T/binary.bin -H sha512)" = "$(sha512sum $T/binary.bin | cut -d' ' -f1)" ]; check $? "sha512 file"
[ "$($E hash -text abc -H sha256)" = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" ]; check $? "sha256(\"abc\") test vector"
echo "      sha256(abc) = $($E hash -text abc -H sha256)"

echo "== 9. Guard rails =="
$E encrypt -in $T/text.txt -c 3des -m gcm -i $ITERS -p "$PW" 2>/dev/null; [ $? -ne 0 ]; check $? "3DES+GCM refused"
$E encrypt -in $T/text.txt -out $T/text.txt -i $ITERS -p "$PW" 2>/dev/null; [ $? -ne 0 ]; check $? "refuses to overwrite input file"
cmp -s $T/text.txt <(printf 'The quick brown fox jumps over the lazy dog.\nLine 2 with UTF-8: héllo wörld ✓\n'); check $? "input file left intact"
$E encrypt -in $T/text.txt -out $T/x.enc -i 10 -p "$PW" 2>/dev/null; [ $? -ne 0 ]; check $? "iteration count below floor refused"
$E decrypt -in $T/text.txt -out $T/x.dec -p "$PW" 2>/dev/null; [ $? -ne 0 ]; check $? "non-encutil file refused (bad magic)"

echo "== 9b. Invalid, malformed and unusual inputs =="
# Every bad input must be refused cleanly: exit code 1 (an error message),
# never a crash (139 = segfault, 134 = abort), and no output file.
refuse() {   # $1 = label, $2 = file to decrypt
  rm -f $T/edge.dec
  $E decrypt -in "$2" -out $T/edge.dec -p "$PW" 2>$T/edge.err; local rc=$?
  [ $rc -eq 1 ] && [ ! -e $T/edge.dec ]
  check $? "$1 -> refused (rc=$rc: $(head -1 $T/edge.err | cut -c1-70))"
  $E info -in "$2" >/dev/null 2>&1; rc=$?
  [ $rc -le 1 ] || bad "$1: 'info' crashed (rc=$rc)"
}
setbyte() {  # $1 = file, $2 = offset, $3 = value (decimal)
  printf "\\x$(printf %02x $3)" | dd of=$1 bs=1 seek=$2 conv=notrunc 2>/dev/null
}
$E encrypt -in $T/text.txt -out $T/good.enc -c aes256 -m cbc -H sha256 -i $ITERS -p "$PW" 2>/dev/null

echo "-- files that are not valid encutil output"
: > $T/zero.enc;                                   refuse "decrypt a 0-byte file" $T/zero.enc
head -c 10 $T/good.enc > $T/tiny.enc;              refuse "decrypt a 10-byte file (shorter than the header)" $T/tiny.enc
head -c 24 $T/good.enc > $T/hdronly.enc;           refuse "decrypt a file that is only the 24-byte header" $T/hdronly.enc
head -c 40 $T/good.enc > $T/nosalt.enc;            refuse "decrypt a file cut off right after the salt" $T/nosalt.enc
{ printf 'ENCU'; head -c 500 /dev/urandom; } > $T/garbage.enc
                                                   refuse "decrypt correct magic followed by random bytes" $T/garbage.enc
head -c 300 /dev/zero > $T/zeros.enc;              refuse "decrypt 300 zero bytes" $T/zeros.enc
refuse "decrypt the plaintext file itself" $T/binary.bin

echo "-- valid file with one header field corrupted"
craft() { cp $T/good.enc $T/craft.enc; setbyte $T/craft.enc $2 $3; refuse "$1" $T/craft.enc; }
craft "version byte = 99"                  4 99
craft "cipher id = 9 (unknown)"            5 9
craft "mode id = 7 (unknown)"              6 7
craft "hash id = 5 (unknown)"              7 5
craft "salt length = 0"                   12 0
craft "IV length = 3"                     13 3
craft "tag length = 5"                    14 5
craft "ciphertext length = huge"          16 255
cp $T/good.enc $T/craft.enc; for o in 8 9 10 11; do setbyte $T/craft.enc $o 0; done
refuse "iteration count = 0" $T/craft.enc
cp $T/good.enc $T/craft.enc; for o in 8 9 10 11; do setbyte $T/craft.enc $o 255; done
refuse "iteration count = 4294967295 (refused at once, no long key derivation)" $T/craft.enc
cp $T/good.enc $T/craft.enc; setbyte $T/craft.enc 5 3; setbyte $T/craft.enc 6 2
refuse "header claims 3DES with GCM" $T/craft.enc

echo "-- bad command-line input"
rc_of() { "$@" >/dev/null 2>&1; echo $?; }
[ "$(rc_of $E decrypt -in $T/does-not-exist.enc -out $T/x.dec -p "$PW")" -eq 1 ]; check $? "input file does not exist -> error"
rc=$(rc_of $E encrypt -in $T -out $T/x.enc -i $ITERS -p "$PW"); [ $rc -ne 0 ] && [ $rc -lt 128 ]; check $? "input is a directory -> error, no crash (rc=$rc)"
[ "$(rc_of $E encrypt -in $T/text.txt -out $T/no-such-dir/x.enc -i $ITERS -p "$PW")" -eq 1 ]; check $? "output folder does not exist -> error"
[ "$(rc_of $E encrypt -in $T/text.txt -out $T/x.enc -i $ITERS -p "")" -eq 1 ]; check $? "empty password refused"
[ "$(rc_of $E encrypt -in $T/text.txt -out $T/x.enc -i 3000000000 -p "$PW")" -eq 1 ]; check $? "iteration count above 2147483647 refused"
[ "$(rc_of $E encrypt -in $T/text.txt -out $T/x.enc -i abc -p "$PW")" -eq 1 ]; check $? "non-numeric iteration count refused"
[ "$(rc_of $E encrypt -in $T/text.txt -out $T/x.enc -c blowfish -p "$PW")" -eq 1 ]; check $? "unknown cipher name refused"
[ "$(rc_of $E frobnicate)" -eq 2 ]; check $? "unknown command prints usage (rc=2)"
[ "$(rc_of $E)" -eq 2 ]; check $? "no arguments prints usage (rc=2)"

echo "-- unusual but valid inputs must still round-trip"
rt() {  # $1 = label, $2 = input file, rest = encrypt options
  local label=$1 in=$2; shift 2
  $E encrypt -in "$in" -out $T/rt.enc -i $ITERS "$@" -p "$PW" 2>/dev/null &&
  $E decrypt -in $T/rt.enc -out $T/rt.dec -p "$PW" 2>/dev/null && cmp -s "$in" $T/rt.dec
  check $? "$label"; rm -f $T/rt.enc $T/rt.dec
}
for n in 1 7 8 9 15 16 17 31 32 33; do head -c $n /dev/urandom > $T/len$n.bin; done
ok_all=0
for n in 1 15 16 17 31 32 33; do
  for cm in "aes128 cbc" "aes256 cbc" "aes256 gcm"; do set -- $cm
    $E encrypt -in $T/len$n.bin -out $T/l.enc -c $1 -m $2 -i $ITERS -p "$PW" 2>/dev/null && $E decrypt -in $T/l.enc -out $T/l.dec -p "$PW" 2>/dev/null && cmp -s $T/len$n.bin $T/l.dec || ok_all=1
  done
done
check $ok_all "AES: plaintexts of 1, 15, 16, 17, 31, 32, 33 bytes (around the 16-byte block boundary)"
ok_all=0
for n in 1 7 8 9 15 16 17; do
  $E encrypt -in $T/len$n.bin -out $T/l.enc -c 3des -m cbc -i $ITERS -p "$PW" 2>/dev/null && $E decrypt -in $T/l.enc -out $T/l.dec -p "$PW" 2>/dev/null && cmp -s $T/len$n.bin $T/l.dec || ok_all=1
done
check $ok_all "3DES: plaintexts of 1, 7, 8, 9, 15, 16, 17 bytes (around the 8-byte block boundary)"
head -c 20971520 /dev/urandom > $T/20mb.bin
rt "20 MiB file, AES-256-GCM (spans more than one 16 MiB internal chunk)" $T/20mb.bin -c aes256 -m gcm
rt "20 MiB file, AES-256-CBC-HMAC (spans more than one internal chunk)"   $T/20mb.bin -c aes256 -m cbc
rt "20 MiB file, 3DES-CBC-HMAC (spans more than one internal chunk)"      $T/20mb.bin -c 3des -m cbc
rm -f $T/20mb.bin
head -c 65536 /dev/zero > $T/allzero.bin;   rt "64 KiB of zero bytes" $T/allzero.bin -m cbc
rt "input that is itself an encutil file (encrypting twice)" $T/good.enc -m gcm
cp $T/text.txt "$T/name with spaces & (odd) chars.txt"
rt "file name with spaces and punctuation" "$T/name with spaces & (odd) chars.txt" -m gcm
UPW='pässwörd with spaces, 日本語 and "quotes" $x'
$E encrypt -in $T/text.txt -out $T/u.enc -i $ITERS -p "$UPW" 2>/dev/null && $E decrypt -in $T/u.enc -out $T/u.dec -p "$UPW" 2>/dev/null && cmp -s $T/text.txt $T/u.dec
check $? "password with spaces, non-ASCII characters and quotes"
LPW=$(head -c 300 /dev/zero | tr '\0' 'k')
$E encrypt -in $T/text.txt -out $T/u.enc -i $ITERS -p "$LPW" 2>/dev/null && $E decrypt -in $T/u.enc -out $T/u.dec -p "$LPW" 2>/dev/null && cmp -s $T/text.txt $T/u.dec
check $? "300-character password (longer than the hash block size)"
rm -f $T/u2.dec; $E decrypt -in $T/u.enc -out $T/u2.dec -p "${LPW}k" 2>/dev/null; [ $? -eq 1 ] && [ ! -e $T/u2.dec ]
check $? "301-character password that differs only in the last character is rejected"
[ "$($E hash -in $T/empty.bin -H sha256)" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ]
check $? "sha256 of an empty file matches the published value"

echo "== 10. Default iteration count (600k) end-to-end, timed =="
s=$(date +%s%N)
$E encrypt -in $T/text.txt -out $T/def.enc -p "$PW" 2>/dev/null && $E decrypt -in $T/def.enc -out $T/def.dec -p "$PW" 2>/dev/null && cmp -s $T/text.txt $T/def.dec
check $? "default settings round trip"
$E info -in $T/def.enc | grep -E 'cipher|mode|hash|iterations' | sed 's/^/      /'
echo "      encrypt+decrypt wall time: $(( ($(date +%s%N) - s) / 1000000 )) ms"

echo "== 10b. Iteration counts above the default =="
# The rest of the suite uses counts that fit in 3 bytes (20,000 / 123,456 / 600,000),
# so the top byte of the 4-byte iteration field is never exercised there.
# 16,909,060 = 0x01020304: every byte of the field is non-zero and different, so a
# byte-order, truncation or sign mistake when writing or reading it changes the value.
# The openssl check proves the count in the header is the one PBKDF2 actually ran with.
# Uses SHA-256 (the faster hash); this section takes about 15-20 s.
for n in 1000000 16909060; do
  f=$T/iter$n.enc
  s0=$(date +%s%N)
  $E encrypt -in $T/text.txt -out $f -c aes256 -m cbc -H sha256 -i $n -p "$PW" 2>/dev/null &&
  $E decrypt -in $f -out $T/iter.dec -p "$PW" 2>/dev/null && cmp -s $T/text.txt $T/iter.dec
  check $? "-i $n: round trip ($(( ($(date +%s%N) - s0) / 1000000 )) ms for encrypt + decrypt)"
  $E info -in $f | grep -q "iterations     : $n\$"
  check $? "-i $n: header reports $n iterations"
  if [ $n -eq 16909060 ]; then
    raw=$(slice $f 8 4 | hexof)
    [ "$raw" = "01020304" ]
    check $? "-i $n: bytes 8-11 of the file are 01 02 03 04 (big-endian, all 4 bytes used; got $raw)"
  fi
  if openssl kdf -keylen 4 -kdfopt digest:SHA256 -kdfopt pass:x -kdfopt salt:y -kdfopt iter:1 PBKDF2 >/dev/null 2>&1; then
    layout $f
    salt=$(slice $f $SALT_OFF $SALT_LEN | hexof)
    stored=$(slice $f $TAG_OFF $TAG_LEN | hexof)
    kdf256() { openssl kdf -keylen $1 -kdfopt digest:SHA256 "${@:2}" PBKDF2 | tr -d ':\n' | tr 'A-F' 'a-f'; }
    km=$(kdf256 32 -kdfopt "pass:$PW" -kdfopt hexsalt:$salt -kdfopt iter:$n)
    kh=$(kdf256 32 -kdfopt hexpass:$km -kdfopt salt:encutil-mac-key-v1 -kdfopt iter:1)
    calc=$( { head -c $TAG_OFF $f; tail -c +$((IV_OFF+1)) $f; } | openssl mac -digest SHA256 -macopt hexkey:$kh HMAC | tr -d '\n' | tr 'A-F' 'a-f')
    [ -n "$calc" ] && [ "$calc" = "$stored" ]
    check $? "-i $n: openssl PBKDF2 with exactly $n iterations reproduces the file's HMAC"
  fi
  rm -f $f $T/iter.dec
done

echo "== 11. Cross-platform known-answer files (encrypted on Linux, committed in fixtures/) =="
# These files were produced once on Ubuntu 24.04. Decrypting them on Windows (or
# any other build) proves the file format and key derivation are byte-compatible.
FX=fixtures
if [ -d $FX ]; then
  for f in $FX/*.enc; do
    $E decrypt -in $f -out $T/fx.dec -p "$PW" 2>/dev/null && cmp -s $FX/plaintext.txt $T/fx.dec
    check $? "decrypt $(basename $f) and match plaintext.txt"
  done
else
  echo "  (skipped: no fixtures/ directory)"
fi

if [ -n "$SKIP_PERF" ]; then
  echo "== 12. Performance and memory: skipped (SKIP_PERF is set) =="
elif [ -f ./perf_tests.sh ]; then
  . ./perf_tests.sh     # shares pass/fail counters; skips itself on non-Linux
fi

echo
echo "RESULTS: $pass passed, $fail failed"
[ $fail -eq 0 ]
