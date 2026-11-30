from secp256k1lab.secp256k1 import GE, G, Scalar
from secp256k1lab.util import bytes_from_int

from chilldkg_ref import chilldkg

from .fixtures import AUX_RAND_HEX, HOSTSECKEYS_HEX, OFF_CURVE_POINT, RANDOMS_HEX
from .util import (
    INPUT_VALIDATION_DESCRIPTION,
    assign_tc_ids,
    bytes_to_hex,
    expect_exception,
    hex_list_to_bytes,
    params_asdict,
    split_input_validation_cases,
    threshold_info_asdict,
)


def pmsg1_with_zero_secshare(pmsg1, secshare, participant_id, t, n):
    # Return the pmsg1 of the participant with id participant_id with the
    # coefficient of degree 1 of its secret polynomial shifted such that its own
    # tweaked secshare becomes 0, so that its pubshare is infinity. All encrypted
    # shares in pmsg1 are shifted accordingly, so that the shares of all
    # participants stay valid. The coefficient of degree 0 doesn't change, so
    # neither does the Taproot tweak.
    assert t >= 2
    pmsg1_parsed = chilldkg.ParticipantMsg1.from_bytes(pmsg1, t=t, n=n)
    delta = -Scalar.from_bytes_checked(secshare) / Scalar(participant_id + 1)
    com = pmsg1_parsed.enc_pmsg.simpl_pmsg.com
    com.ges[1] = com.ges[1] + delta * G
    for j in range(n):
        pmsg1_parsed.enc_pmsg.enc_shares[j] += delta * Scalar(j + 1)
    return pmsg1_parsed.to_bytes()


def pmsgs1_with_infinite_sum(pmsgs1, t, n):
    # Return pmsgs1 in which the last participant has replaced its commitment to
    # the secret by the negated sum of the other participants' commitments, so
    # that the sum of the commitments to the secrets is infinity.
    pmsgs1_parsed = [
        chilldkg.ParticipantMsg1.from_bytes(pmsg1, t=t, n=n) for pmsg1 in pmsgs1
    ]
    coms = [pmsg1.enc_pmsg.simpl_pmsg.com for pmsg1 in pmsgs1_parsed]
    coms[n - 1].ges[0] = -GE.sum(*(com.commitment_to_secret() for com in coms[:-1]))
    return pmsgs1[:-1] + [pmsgs1_parsed[n - 1].to_bytes()]


def recovery_data_signed_by_all(pmsgs1, params, hostseckeys, aux_rand):
    # Run coordinator_step1 on pmsgs1 and return the recovery data with a
    # certificate in which all participants have signed the resulting
    # transcript, so that the certificate is valid.
    cstate, _ = chilldkg.coordinator_step1(pmsgs1, params)
    eq_input = cstate.eq_input
    cert = chilldkg.certeq_coordinator_step(
        [
            chilldkg.certeq_participant_step(hostseckeys[i], i, eq_input, aux_rand)
            for i in range(len(hostseckeys))
        ]
    )
    return eq_input + cert


def generate_hostpubkey_vectors():
    description = [
        "Test vectors for hostpubkey_gen(hostseckey).",
        "Generates a compressed public key (33 bytes) from a 32-byte host secret key.",
        "",
        "For each valid test case:",
        "  Call hostpubkey_gen(hostseckey) and verify the result equals expectedHostpubkey.",
        "",
        "For each error test case:",
        "  Call hostpubkey_gen(hostseckey) and verify it raises an exception matching expectedError.",
        "  The expectedError object contains 'type' (the exception class name).",
        *INPUT_VALIDATION_DESCRIPTION,
    ]
    valid_cases = []
    error_cases = []

    # --- Valid test case ---
    hostseckey = bytes.fromhex(
        "631C047D50A67E45E27ED1FF25FCE179CAF059A2120D346ACD9774C1F2BAB66F"
    )
    expected_pubkey = chilldkg.hostpubkey_gen(hostseckey)
    valid_cases.append(
        {
            "hostseckey": bytes_to_hex(hostseckey),
            "expectedHostpubkey": bytes_to_hex(expected_pubkey),
            "comment": "valid host secret key",
        }
    )

    # --- Error test case: Wrong length ---
    short_hostseckey = bytes.fromhex("631C047D50A67E45E27ED1FF25FCE179")
    assert len(short_hostseckey) == 16
    error = expect_exception(
        lambda: chilldkg.hostpubkey_gen(short_hostseckey), ValueError
    )
    error_cases.append(
        {
            "hostseckey": bytes_to_hex(short_hostseckey),
            "expectedError": error,
            "comment": "length of host secret key is not 32 bytes",
        }
    )
    # --- Error test case: Out-of-range hostseckey ---
    invalid_hostseckey = bytes_from_int(Scalar.SIZE)
    error = expect_exception(
        lambda: chilldkg.hostpubkey_gen(invalid_hostseckey), chilldkg.HostSeckeyError
    )
    error_cases.append(
        {
            "hostseckey": bytes_to_hex(invalid_hostseckey),
            "expectedError": error,
            "comment": "host secret key is out of range",
        }
    )
    # --- Error test case: zeroed hostseckey ---
    zeroed_hostseckey = b"\x00" * 32
    error = expect_exception(
        lambda: chilldkg.hostpubkey_gen(zeroed_hostseckey), chilldkg.HostSeckeyError
    )
    error_cases.append(
        {
            "hostseckey": bytes_to_hex(zeroed_hostseckey),
            "expectedError": error,
            "comment": "zeroed host secret key",
        }
    )

    groups = [{"validTestCases": valid_cases, "errorTestCases": error_cases}]
    split_input_validation_cases(groups)
    total_tests = assign_tc_ids(groups)
    return {
        "description": description,
        "totalTests": total_tests,
        **groups[0],
    }


def generate_params_hash_vectors():
    description = [
        "Test vectors for params_hash(params).",
        "Computes a 32-byte hash of the session parameters (hostpubkeys, threshold).",
        "",
        "For each valid test case:",
        "  Call params_hash(params) and verify the result equals expectedParamsHash.",
        "",
        "For each error test case:",
        "  Call params_hash(params) and verify it raises an exception matching expectedError.",
        "  The expectedError object contains 'type' (the exception class name).",
        "  Some errors include 'participantId' (identifier of the blamed participant)",
        "  or 'participantId1'/'participantId2' (identifiers of participants with duplicate keys).",
    ]
    valid_cases = []
    error_cases = []
    hostseckeys = hex_list_to_bytes(HOSTSECKEYS_HEX[:3])
    hostpubkeys = [chilldkg.hostpubkey_gen(sk) for sk in hostseckeys]

    # --- Valid test cases ---
    max_hostpubkeys = [
        chilldkg.hostpubkey_gen(bytes_from_int(i + 1))
        for i in range(chilldkg.MAX_PARTICIPANTS)
    ]
    cases = [
        {"hostpubkeys": hostpubkeys, "t": 2, "comment": "standard 2-of-3 threshold"},
        {"hostpubkeys": hostpubkeys, "t": 1, "comment": "min threshold value"},
        {
            "hostpubkeys": hostpubkeys,
            "t": len(hostpubkeys),
            "comment": "max threshold value",
        },
        {
            "hostpubkeys": max_hostpubkeys,
            "t": 2,
            "comment": f"max number of participants ({chilldkg.MAX_PARTICIPANTS})",
        },
    ]

    for case in cases:
        params = chilldkg.SessionParams(case["hostpubkeys"], case["t"])
        expected_params_hash = chilldkg.params_hash(params)
        test_case = {
            "params": params_asdict(params),
            "expectedParamsHash": bytes_to_hex(expected_params_hash),
            "comment": case["comment"],
        }
        valid_cases.append(test_case)

    # --- Error test case: Invalid threshold ---
    t = 0
    invalid_params = chilldkg.SessionParams(hostpubkeys, t)
    error = expect_exception(
        lambda: chilldkg.params_hash(invalid_params), chilldkg.ThresholdOrCountError
    )
    error_cases.append(
        {
            "params": params_asdict(invalid_params),
            "expectedError": error,
            "comment": "invalid threshold value",
        }
    )
    # --- Error test case: n > MAX_PARTICIPANTS ---
    too_many_hostpubkeys = [
        chilldkg.hostpubkey_gen(bytes_from_int(i + 1))
        for i in range(chilldkg.MAX_PARTICIPANTS + 1)
    ]
    t = 2
    invalid_params = chilldkg.SessionParams(too_many_hostpubkeys, t)
    error = expect_exception(
        lambda: chilldkg.params_hash(invalid_params), chilldkg.ThresholdOrCountError
    )
    error_cases.append(
        {
            "params": params_asdict(invalid_params),
            "expectedError": error,
            "comment": f"number of participants exceeds {chilldkg.MAX_PARTICIPANTS}",
        }
    )
    # --- Error test case: hostpubkeys list contains an invalid value ---
    invalid_hostpubkey = OFF_CURVE_POINT
    t = 2
    with_invalid = [hostpubkeys[0], invalid_hostpubkey, hostpubkeys[2]]
    invalid_params = chilldkg.SessionParams(with_invalid, t)
    error = expect_exception(
        lambda: chilldkg.params_hash(invalid_params), chilldkg.InvalidHostPubkeyError
    )
    error_cases.append(
        {
            "params": params_asdict(invalid_params),
            "expectedError": error,
            "comment": "hostpubkeys list contains an invalid value",
        }
    )
    # --- Error test case: hostpubkeys list contains duplicate values ---
    t = 2
    with_duplicate = [hostpubkeys[0], hostpubkeys[1], hostpubkeys[2], hostpubkeys[1]]
    duplicate_params = chilldkg.SessionParams(with_duplicate, t)
    error = expect_exception(
        lambda: chilldkg.params_hash(duplicate_params),
        chilldkg.DuplicateHostPubkeyError,
    )
    error_cases.append(
        {
            "params": params_asdict(duplicate_params),
            "expectedError": error,
            "comment": "hostpubkeys list contains duplicate values",
        }
    )

    groups = [{"validTestCases": valid_cases, "errorTestCases": error_cases}]
    split_input_validation_cases(groups)
    total_tests = assign_tc_ids(groups)
    return {
        "description": description,
        "totalTests": total_tests,
        **groups[0],
    }


def generate_recover_vectors():
    description = [
        "Test vectors for participant_recover(hostseckey, recovery_data) and",
        "coordinator_recover(recovery_data).",
        "Recovers the secret share (participants only), the threshold info, and the session",
        "parameters from serialized recovery data.",
        "If hostseckey is null, recovery is performed as coordinator (secshare will be null).",
        "If hostseckey is a 32-byte hex string, recovery is performed as the corresponding participant.",
        "",
        "For each valid test case:",
        "  Call participant_recover(hostseckey, recoveryData) or coordinator_recover(recoveryData)",
        "  (if hostseckey is null) and verify the result matches expectedOutput.",
        "  expectedOutput contains 'secshare' (null for the coordinator), 'thresholdInfo'",
        "  (with t, threshPk, pubshares), and 'params' (with hostpubkeys, t).",
        "",
        "For each error test case:",
        "  Call participant_recover(hostseckey, recoveryData) or coordinator_recover(recoveryData)",
        "  (if hostseckey is null) and verify it raises an exception matching expectedError.",
        *INPUT_VALIDATION_DESCRIPTION,
    ]
    valid_cases = []
    error_cases = []

    hostseckeys = hex_list_to_bytes(HOSTSECKEYS_HEX[:3])
    hostpubkeys = [chilldkg.hostpubkey_gen(sk) for sk in hostseckeys]
    params = chilldkg.SessionParams(hostpubkeys, 2)
    randoms = hex_list_to_bytes(RANDOMS_HEX[:3])
    assert len(randoms) == len(hostpubkeys)
    pstates1 = []
    pmsgs1 = []
    for i in range(len(hostpubkeys)):
        state, msg = chilldkg.participant_step1(hostseckeys[i], params, randoms[i])
        pstates1.append(state)
        pmsgs1.append(msg)
    cstate, cmsg1 = chilldkg.coordinator_step1(pmsgs1, params)

    aux_rand = bytes.fromhex(AUX_RAND_HEX)
    pstates2 = []
    pmsgs2 = []
    for i in range(len(hostpubkeys)):
        state, msg = chilldkg.participant_step2(
            hostseckeys[i], pstates1[i], cmsg1, aux_rand
        )
        pstates2.append(state)
        pmsgs2.append(msg)
    cmsg2, cinfo, crec = chilldkg.coordinator_finalize(cstate, pmsgs2)

    # --- Valid test case: participant recovery, one per participant index ---
    for i in range(len(hostpubkeys)):
        psecshare, pinfo, prec = chilldkg.participant_finalize(pstates2[i], cmsg2)
        assert prec == crec
        psecshare_rec, pinfo_rec, params_rec = chilldkg.participant_recover(
            hostseckeys[i], prec
        )
        assert psecshare_rec == psecshare
        assert pinfo_rec == pinfo
        assert params_rec == params
        valid_cases.append(
            {
                "hostseckey": bytes_to_hex(hostseckeys[i]),
                "recoveryData": bytes_to_hex(prec),
                "expectedOutput": {
                    "secshare": bytes_to_hex(psecshare_rec),
                    "thresholdInfo": threshold_info_asdict(pinfo_rec),
                    "params": params_asdict(params_rec),
                },
                "comment": f"participant recovery (idx = {i})",
            }
        )
    # --- Valid test case: coordinator recovery ---
    cinfo_rec, params_rec = chilldkg.coordinator_recover(crec)
    assert cinfo_rec == cinfo
    assert params_rec == params
    valid_cases.append(
        {
            "hostseckey": None,
            "recoveryData": bytes_to_hex(crec),
            "expectedOutput": {
                "secshare": None,
                "thresholdInfo": threshold_info_asdict(cinfo_rec),
                "params": params_asdict(params_rec),
            },
            "comment": "coordinator recovery",
        }
    )

    # --- Error test case: recovery data of invalid length ---
    invalid_crec = crec[1:]
    error = expect_exception(
        lambda: chilldkg.coordinator_recover(invalid_crec), chilldkg.RecoveryDataError
    )
    error_cases.append(
        {
            "hostseckey": None,
            "recoveryData": bytes_to_hex(invalid_crec),
            "expectedError": error,
            "comment": "recovery data of invalid length",
        }
    )
    # --- Error test case: first coefficient of sum_coms is invalid ---
    invalid_ge = OFF_CURVE_POINT
    invalid_crec = crec[:4] + invalid_ge + crec[4 + 33 :]
    error = expect_exception(
        lambda: chilldkg.coordinator_recover(invalid_crec), chilldkg.RecoveryDataError
    )
    error_cases.append(
        {
            "hostseckey": None,
            "recoveryData": bytes_to_hex(invalid_crec),
            "expectedError": error,
            "comment": "first coefficient of sum_coms is invalid",
        }
    )
    # --- Error test case: last share in enc_secshare list is out of range ---
    n = len(hostpubkeys)
    cert_len = chilldkg.certeq_cert_len(n)
    invalid_encshare = bytes.fromhex(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"
    )
    invalid_crec = crec[: -cert_len - 32] + invalid_encshare + crec[-cert_len:]
    error = expect_exception(
        lambda: chilldkg.coordinator_recover(invalid_crec), chilldkg.RecoveryDataError
    )
    error_cases.append(
        {
            "hostseckey": None,
            "recoveryData": bytes_to_hex(invalid_crec),
            "expectedError": error,
            "comment": "last share in enc_secshare list is invalid",
        }
    )
    # --- Error test case: invalid threshold ---
    t = params.t
    invalid_crec = b"\x00" * 4 + crec[4 + 33 * t :]
    error = expect_exception(
        lambda: chilldkg.coordinator_recover(invalid_crec), chilldkg.RecoveryDataError
    )
    error_cases.append(
        {
            "hostseckey": None,
            "recoveryData": bytes_to_hex(invalid_crec),
            "expectedError": error,
            "comment": "invalid threshold",
        }
    )
    # --- Error test case: first pubkey in the hostpubkey list is invalid ---
    invalid_ge = OFF_CURVE_POINT
    invalid_crec = crec[: 4 + 33 * t] + invalid_ge + crec[4 + 33 * t + 33 :]
    error = expect_exception(
        lambda: chilldkg.coordinator_recover(invalid_crec), chilldkg.RecoveryDataError
    )
    error_cases.append(
        {
            "hostseckey": None,
            "recoveryData": bytes_to_hex(invalid_crec),
            "expectedError": error,
            "comment": "first pubkey in the hostpubkey list is invalid",
        }
    )
    # --- Error test case: last pubnonce in the pubnonces list was tampered with ---
    n = len(hostpubkeys)
    cert_len = chilldkg.certeq_cert_len(n)
    rand_ge = bytes.fromhex(
        "03421F5FC9A21065445C96FDB91C0C1E2F2431741C72713B4B99DDCB316F31E9FC"
    )
    invalid_crec = (
        crec[: -cert_len - 32 * n - 33] + rand_ge + crec[-cert_len - 32 * n :]
    )
    error = expect_exception(
        lambda: chilldkg.coordinator_recover(invalid_crec), chilldkg.RecoveryDataError
    )
    error_cases.append(
        {
            "hostseckey": None,
            "recoveryData": bytes_to_hex(invalid_crec),
            "expectedError": error,
            "comment": "last pubnonce in the pubnonces list was tampered with (doesn't match signed certificate)",
        }
    )
    # --- Error test case: last signature in the certificate is invalid ---
    rand_sig = bytes.fromhex(
        "09C289578B96E6283AB13E4741FB489FC147FB1A5F446A314BA73C052131EFB04B83247A0BCEDF5205202AD64188B24B0BC5B51A17AEB218BD98DBE000C843B9"
    )
    invalid_crec = crec[:-64] + rand_sig
    error = expect_exception(
        lambda: chilldkg.coordinator_recover(invalid_crec), chilldkg.RecoveryDataError
    )
    error_cases.append(
        {
            "hostseckey": None,
            "recoveryData": bytes_to_hex(invalid_crec),
            "expectedError": error,
            "comment": "last signature in the certificate is invalid",
        }
    )
    # --- Error test case: valid certificate, but a pubshare is infinity ---
    # Participant 1 shifts its coefficient of degree 1 such that its own
    # tweaked secshare becomes 0, keeps all shares valid, and signs anyway.
    faulty_pmsgs1 = list(pmsgs1)
    faulty_pmsgs1[1] = pmsg1_with_zero_secshare(
        pmsgs1[1], pstates2[1].secshare, 1, t, n
    )
    invalid_crec = recovery_data_signed_by_all(
        faulty_pmsgs1, params, hostseckeys, aux_rand
    )
    error = expect_exception(
        lambda: chilldkg.coordinator_recover(invalid_crec), chilldkg.RecoveryDataError
    )
    assert "Infinite pubshare" in error["message"]
    error_cases.append(
        {
            "hostseckey": None,
            "recoveryData": bytes_to_hex(invalid_crec),
            "expectedError": error,
            "comment": "valid certificate, but the pubshare of the participant with id 1 is infinity (coordinator recovery)",
        }
    )
    error_participant = expect_exception(
        lambda: chilldkg.participant_recover(hostseckeys[1], invalid_crec),
        chilldkg.RecoveryDataError,
    )
    assert error_participant == error
    error_cases.append(
        {
            "hostseckey": bytes_to_hex(hostseckeys[1]),
            "recoveryData": bytes_to_hex(invalid_crec),
            "expectedError": error,
            "comment": "valid certificate, but the pubshare of the participant with id 1 is infinity (participant recovery)",
        }
    )
    # --- Error test case: valid certificate, but the sum of the commitments to the secrets is infinity ---
    # The last participant replaces its commitment to the secret by the negated
    # sum of the other participants' commitments, and all participants sign
    # anyway.
    faulty_pmsgs1 = pmsgs1_with_infinite_sum(pmsgs1, t, n)
    invalid_crec = recovery_data_signed_by_all(
        faulty_pmsgs1, params, hostseckeys, aux_rand
    )
    error = expect_exception(
        lambda: chilldkg.coordinator_recover(invalid_crec), chilldkg.RecoveryDataError
    )
    assert "Infinite sum" in error["message"]
    error_cases.append(
        {
            "hostseckey": None,
            "recoveryData": bytes_to_hex(invalid_crec),
            "expectedError": error,
            "comment": "valid certificate, but the sum of the commitments to the secrets is infinity (coordinator recovery)",
        }
    )
    error_participant = expect_exception(
        lambda: chilldkg.participant_recover(hostseckeys[0], invalid_crec),
        chilldkg.RecoveryDataError,
    )
    assert error_participant == error
    error_cases.append(
        {
            "hostseckey": bytes_to_hex(hostseckeys[0]),
            "recoveryData": bytes_to_hex(invalid_crec),
            "expectedError": error,
            "comment": "valid certificate, but the sum of the commitments to the secrets is infinity (participant recovery)",
        }
    )
    # --- Error test case: invalid hostseckey ---
    short_hostseckey = bytes.fromhex("631C047D50A67E45E27ED1FF25FCE179")
    assert len(short_hostseckey) == 16
    error = expect_exception(
        lambda: chilldkg.participant_recover(short_hostseckey, crec), ValueError
    )
    error_cases.append(
        {
            "hostseckey": bytes_to_hex(short_hostseckey),
            "recoveryData": bytes_to_hex(crec),
            "expectedError": error,
            "comment": "invalid hostseckey",
        }
    )
    # --- Error test case: hostseckey doesn't match any hostpubkey ---
    rand_hostseckey = bytes.fromhex(
        "759DE9306FB02B3D84C455112BF1F3360401DC383ECD1FCEDE59EC809D6F9FE7"
    )
    error = expect_exception(
        lambda: chilldkg.participant_recover(rand_hostseckey, crec),
        chilldkg.HostSeckeyError,
    )
    error_cases.append(
        {
            "hostseckey": bytes_to_hex(rand_hostseckey),
            "recoveryData": bytes_to_hex(crec),
            "expectedError": error,
            "comment": "host secret key doesn't match any hostpubkey",
        }
    )
    # --- Error test case: zero hostseckey ---
    zero_hostseckey = b"\x00" * 32
    error = expect_exception(
        lambda: chilldkg.participant_recover(zero_hostseckey, crec),
        chilldkg.HostSeckeyError,
    )
    error_cases.append(
        {
            "hostseckey": bytes_to_hex(zero_hostseckey),
            "recoveryData": bytes_to_hex(crec),
            "expectedError": error,
            "comment": "host secret key is zero",
        }
    )
    # --- Error test case: out-of-range hostseckey ---
    overflow_hostseckey = bytes_from_int(Scalar.SIZE)
    error = expect_exception(
        lambda: chilldkg.participant_recover(overflow_hostseckey, crec),
        chilldkg.HostSeckeyError,
    )
    error_cases.append(
        {
            "hostseckey": bytes_to_hex(overflow_hostseckey),
            "recoveryData": bytes_to_hex(crec),
            "expectedError": error,
            "comment": "host secret key is out of range",
        }
    )
    # --- Error test case: recovery data shorter than the threshold field ---
    short_crec = crec[:3]
    error = expect_exception(
        lambda: chilldkg.coordinator_recover(short_crec), chilldkg.RecoveryDataError
    )
    error_cases.append(
        {
            "hostseckey": None,
            "recoveryData": bytes_to_hex(short_crec),
            "expectedError": error,
            "comment": "recovery data is shorter than 4 bytes",
        }
    )
    # --- Error test case: trailing byte after the per-participant data ---
    padded_crec = crec + b"\x00"
    error = expect_exception(
        lambda: chilldkg.coordinator_recover(padded_crec), chilldkg.RecoveryDataError
    )
    error_cases.append(
        {
            "hostseckey": None,
            "recoveryData": bytes_to_hex(padded_crec),
            "expectedError": error,
            "comment": "recovery data length is not a multiple of the per-participant size",
        }
    )

    groups = [{"validTestCases": valid_cases, "errorTestCases": error_cases}]
    split_input_validation_cases(groups)
    total_tests = assign_tc_ids(groups)
    return {
        "description": description,
        "totalTests": total_tests,
        **groups[0],
    }
