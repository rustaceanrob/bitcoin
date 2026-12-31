// Copyright (c) 2011-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <common/bip352.h>
#include <key.h>
#include <key_io.h>
#include <script/script.h>
#include <test/data/key_io_invalid.json.h>
#include <test/data/key_io_valid.json.h>
#include <test/util/common.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(key_io_tests, BasicTestingSetup)

// Goal: check that parsed keys match test payload
BOOST_AUTO_TEST_CASE(key_io_valid_parse)
{
    UniValue tests = read_json(json_tests::key_io_valid);
    CKey privkey;
    SelectParams(ChainType::MAIN);

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        std::string strTest = test.write();
        if (test.size() < 3) { // Allow for extra stuff (useful for comments)
            BOOST_ERROR("Bad test: " << strTest);
            continue;
        }
        std::string exp_base58string = test[0].get_str();
        const std::vector<std::byte> exp_payload{ParseHex<std::byte>(test[1].get_str())};
        const UniValue &metadata = test[2].get_obj();
        bool isPrivkey = metadata.find_value("isPrivkey").get_bool();
        SelectParams(ChainTypeFromString(metadata.find_value("chain").get_str()).value());
        bool try_case_flip = metadata.find_value("tryCaseFlip").isNull() ? false : metadata.find_value("tryCaseFlip").get_bool();
        if (isPrivkey) {
            bool isCompressed = metadata.find_value("isCompressed").get_bool();
            // Must be valid private key
            privkey = DecodeSecret(exp_base58string);
            BOOST_CHECK_MESSAGE(privkey.IsValid(), "!IsValid:" + strTest);
            BOOST_CHECK_MESSAGE(privkey.IsCompressed() == isCompressed, "compressed mismatch:" + strTest);
            BOOST_CHECK_MESSAGE(std::ranges::equal(privkey, exp_payload), "key mismatch:" + strTest);

            // Private key must be invalid public key
            BOOST_CHECK_MESSAGE(!StandardScript::FromString(exp_base58string), "IsValid privkey as pubkey:" + strTest);
        } else {
            // Must be valid public key
            const auto destination = StandardScript::FromString(exp_base58string);
            BOOST_REQUIRE_MESSAGE(destination, "!IsValid:" + strTest);
            BOOST_CHECK_EQUAL(HexStr(GetScriptForDestination(*destination)), HexStr(exp_payload));

            // Try flipped case version
            for (char& c : exp_base58string) {
                if (c >= 'a' && c <= 'z') {
                    c = (c - 'a') + 'A';
                } else if (c >= 'A' && c <= 'Z') {
                    c = (c - 'A') + 'a';
                }
            }
            const auto flipped = StandardScript::FromString(exp_base58string);
            BOOST_CHECK_MESSAGE(flipped.has_value() == try_case_flip, "!IsValid case flipped:" + strTest);
            if (flipped) {
                BOOST_CHECK_EQUAL(HexStr(GetScriptForDestination(*flipped)), HexStr(exp_payload));
            }

            // Public key must be invalid private key
            privkey = DecodeSecret(exp_base58string);
            BOOST_CHECK_MESSAGE(!privkey.IsValid(), "IsValid pubkey as privkey:" + strTest);
        }
    }
}

// Goal: check that generated keys match test vectors
BOOST_AUTO_TEST_CASE(key_io_valid_gen)
{
    UniValue tests = read_json(json_tests::key_io_valid);

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        std::string strTest = test.write();
        if (test.size() < 3) // Allow for extra stuff (useful for comments)
        {
            BOOST_ERROR("Bad test: " << strTest);
            continue;
        }
        std::string exp_base58string = test[0].get_str();
        std::vector<unsigned char> exp_payload = ParseHex(test[1].get_str());
        const UniValue &metadata = test[2].get_obj();
        bool isPrivkey = metadata.find_value("isPrivkey").get_bool();
        SelectParams(ChainTypeFromString(metadata.find_value("chain").get_str()).value());
        if (isPrivkey) {
            bool isCompressed = metadata.find_value("isCompressed").get_bool();
            CKey key;
            key.Set(exp_payload.begin(), exp_payload.end(), isCompressed);
            assert(key.IsValid());
            BOOST_CHECK_MESSAGE(EncodeSecret(key) == exp_base58string, "result mismatch: " + strTest);
        } else {
            CScript exp_script(exp_payload.begin(), exp_payload.end());
            const auto dest = StandardScript::FromScript(exp_script);
            BOOST_REQUIRE(dest);
            std::string address = EncodeDestination(*dest);

            BOOST_CHECK_EQUAL(address, exp_base58string);
        }
    }

    SelectParams(ChainType::MAIN);
}


// Goal: check that base58 parsing code is robust against a variety of corrupted data
BOOST_AUTO_TEST_CASE(key_io_invalid)
{
    UniValue tests = read_json(json_tests::key_io_invalid); // Negative testcases
    CKey privkey;

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        std::string strTest = test.write();
        if (test.size() < 1) // Allow for extra stuff (useful for comments)
        {
            BOOST_ERROR("Bad test: " << strTest);
            continue;
        }
        std::string exp_base58string = test[0].get_str();

        // must be invalid as public and as private key
        for (const auto& chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::SIGNET, ChainType::REGTEST}) {
            SelectParams(chain);
            BOOST_CHECK_MESSAGE(!StandardScript::FromString(exp_base58string), "IsValid pubkey in mainnet:" + strTest);
            privkey = DecodeSecret(exp_base58string);
            BOOST_CHECK_MESSAGE(!privkey.IsValid(), "IsValid privkey in mainnet:" + strTest);
        }
    }
}

BOOST_AUTO_TEST_CASE(decode_payment_address_silent_payments)
{
    SelectParams(ChainType::MAIN);
    const std::string sp_address{"sp1qq22l5s6l9460ww6t4tkzsy2a7zejurcmzz35pt0ffrzk5erlaykdcqugecjjnjqf7ggq39vl6wexjlm00n66z94v675n7wcux6d2krr68gdjvfn2"};
    const auto sp_dest{bip352::DecodeSilentPaymentsAddress(sp_address, Params())};
    BOOST_REQUIRE(sp_dest);
    for (const auto& address : {sp_address, ToUpper(sp_address)}) {
        const auto dest{decode_payment_address(address)};
        BOOST_REQUIRE_MESSAGE(dest, address);
        BOOST_CHECK_EQUAL(*dest, Destination{*sp_dest});
        BOOST_CHECK(!dest->GetIf<StandardScript>());
        BOOST_CHECK_EQUAL(bip352::EncodeSilentPaymentsAddress(*dest->GetIf<SilentPaymentsDestination>(), Params()), sp_address);
    }

    const std::string p2wpkh_address{"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"};
    const auto dest{decode_payment_address(p2wpkh_address)};
    BOOST_REQUIRE(dest);
    BOOST_CHECK_EQUAL(*dest, Destination{*StandardScript::FromString(p2wpkh_address)});
    BOOST_CHECK(!dest->GetIf<SilentPaymentsDestination>());
}

BOOST_AUTO_TEST_CASE(decode_payment_address_errors)
{
    SelectParams(ChainType::MAIN);
    struct InvalidVector {
        std::string address;
        std::string expected_error;
        std::vector<int> expected_error_locations;
    };
    const InvalidVector invalid_vectors[]{
        {"sp1qq22l5s6l9460ww6t4tkzsy2a7zejurcmzz35pt0ffrzk5erlaykdcqugecjjnjqf7ggq39vl6wexjlm00n66z94v675n7wcux6d2krr68gdjvfn3",
         "Invalid Bech32m checksum", {115}},
        {"sp1qqgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2qugecjjnjqf7ggq39vl6wexjlm00n66z94v675n7wcux6d2krr68g25havg",
         "Invalid Silent payments address", {}},
        {"tsp1qqthpye3hdcnydp9temp7yduy6uw5h2nw8u9fz677ccrna280qwj3uq60zeqs3zfpj3age62h4ljq2lyawwdecmk8a545yysk4x3tu3skjqm2thu6",
         "Invalid or unsupported Segwit (Bech32) or Base58 encoding.", {}},
        {"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", "Invalid Bech32 checksum", {41}},
    };
    for (const auto& vec : invalid_vectors) {
        const auto dest{decode_payment_address(vec.address)};
        BOOST_REQUIRE_MESSAGE(!dest, vec.address);
        BOOST_CHECK_EQUAL(dest.error().message, vec.expected_error);
        BOOST_CHECK_EQUAL_COLLECTIONS(dest.error().locations.begin(), dest.error().locations.end(),
                                      vec.expected_error_locations.begin(), vec.expected_error_locations.end());
    }
}

BOOST_AUTO_TEST_SUITE_END()
