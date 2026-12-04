#	$OpenBSD: keygen-sshfp.sh,v 1.4 2026/12/27 08:58:14 markus Exp $
#	Placed in the Public Domain.

tid="keygen-sshfp"

trace "keygen fingerprints"
fp=`${SSHKEYGEN} -r test -f ${SRC}/ed25519_openssh.pub | \
    awk '$5=="1"{print $6}'`
if [ "$fp" != "8a8647a7567e202ce317e62606c799c53d4c121f" ]; then
	fail "keygen fingerprint sha1"
fi
fp=`${SSHKEYGEN} -r test -f ${SRC}/ed25519_openssh.pub | \
    awk '$5=="2"{print $6}'`
if [ "$fp" != \
    "54a506fb849aafb9f229cf78a94436c281efcb4ae67c8a430e8c06afcb5ee18f" ]; then
	fail "keygen fingerprint sha256"
fi

# Expect two lines of output without an explicit algorithm
fp=`${SSHKEYGEN} -r test -f ${SRC}/ed25519_openssh.pub | wc -l`
if [ $(($fp + 0)) -ne 2 ] ; then
	fail "incorrect number of SSHFP records $fp (expected 2)"
fi

# Test explicit algorithm selection
exp="test IN SSHFP 4 1 8a8647a7567e202ce317e62606c799c53d4c121f"
fp=`${SSHKEYGEN} -Ohashalg=sha1 -r test -f ${SRC}/ed25519_openssh.pub`
if [ "x$exp" != "x$fp" ] ; then
	fail "incorrect SHA1 SSHFP output"
fi

exp="test IN SSHFP 4 2 54a506fb849aafb9f229cf78a94436c281efcb4ae67c8a430e8c06afcb5ee18f"
fp=`${SSHKEYGEN} -Ohashalg=sha256 -r test -f ${SRC}/ed25519_openssh.pub`
if [ "x$exp" != "x$fp" ] ; then
	fail "incorrect SHA256 SSHFP output"
fi

if ${SSH} -Q key-plain | grep -q '^ssh-ed448$'; then
	fp=`${SSHKEYGEN} -r test -f ${SRC}/ed448_openssh.pub | \
	    awk '$5=="1"{print $6}'`
	if [ "$fp" != "90ae36c2840a28da220ec346d116cf4e262e6cfe" ]; then
		fail "ed448 keygen fingerprint sha1"
	fi
	fp=`${SSHKEYGEN} -r test -f ${SRC}/ed448_openssh.pub | \
	    awk '$5=="2"{print $6}'`
	if [ "$fp" != \
	    "6a1464a448902534ad7c8dbebb90dac28fef304fc67e9645790107e95879a406" ]; then
		fail "ed448 keygen fingerprint sha256"
	fi

	# Expect two lines of output without an explicit algorithm
	fp=`${SSHKEYGEN} -r test -f ${SRC}/ed448_openssh.pub | wc -l`
	if [ $(($fp + 0)) -ne 2 ] ; then
		fail "incorrect number of ED448 SSHFP records $fp (expected 2)"
	fi

	# Test explicit algorithm selection
	exp="test IN SSHFP 6 1 90ae36c2840a28da220ec346d116cf4e262e6cfe"
	fp=`${SSHKEYGEN} -Ohashalg=sha1 -r test -f ${SRC}/ed448_openssh.pub`
	if [ "x$exp" != "x$fp" ] ; then
		fail "incorrect ED448 SHA1 SSHFP output"
	fi

	exp="test IN SSHFP 6 2 6a1464a448902534ad7c8dbebb90dac28fef304fc67e9645790107e95879a406"
	fp=`${SSHKEYGEN} -Ohashalg=sha256 -r test -f ${SRC}/ed448_openssh.pub`
	if [ "x$exp" != "x$fp" ] ; then
		fail "incorrect ED448 SHA256 SSHFP output"
	fi
fi

if ${SSH} -Q key-plain | grep ssh-rsa >/dev/null; then
	fp=`${SSHKEYGEN} -r test -f ${SRC}/rsa_openssh.pub | awk '$5=="1"{print $6}'`
	if [ "$fp" != "07f2aeedccd31a2a1c2a96435f61ba5bf72e757c" ]; then
		fail "keygen fingerprint sha1"
	fi
	fp=`${SSHKEYGEN} -r test -f ${SRC}/rsa_openssh.pub | awk '$5=="2"{print $6}'`
	if [ "$fp" != \
	    "9cc570336e0711af262f562527d1b5430219f0c58d86e40470d24464fc2e5055" ]; then
		fail "keygen fingerprint sha256"
	fi
fi

