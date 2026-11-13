// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>

#include <crypto/sha256.h>
#include <hash.h>
#include <pubkey.h>
#include <script/script.h>
#include <script/solver.h>
#include <uint256.h>
#include <util/check.h>
#include <util/hash_type.h>

#include <vector>

typedef std::vector<unsigned char> valtype;

ScriptHash::ScriptHash(const CScript& in) : BaseHash(Hash160(in)) {}

PKHash::PKHash(const CPubKey& pubkey) : BaseHash(pubkey.GetID()) {}
PKHash::PKHash(const CKeyID& pubkey_id) : BaseHash(pubkey_id) {}

WitnessV0KeyHash::WitnessV0KeyHash(const CPubKey& pubkey) : BaseHash(pubkey.GetID()) {}
WitnessV0KeyHash::WitnessV0KeyHash(const PKHash& pubkey_hash) : BaseHash{pubkey_hash} {}

CKeyID ToKeyID(const PKHash& key_hash)
{
    return CKeyID{uint160{key_hash}};
}

CKeyID ToKeyID(const WitnessV0KeyHash& key_hash)
{
    return CKeyID{uint160{key_hash}};
}

CScriptID ToScriptID(const ScriptHash& script_hash)
{
    return CScriptID{uint160{script_hash}};
}

WitnessV0ScriptHash::WitnessV0ScriptHash(const CScript& in)
{
    CSHA256().Write(in.data(), in.size()).Finalize(begin());
}

bool SilentPaymentsDestination::IsValid() const
{
    if (m_version >= 31) return false;
    // V0 address has no extension data
    if (m_version == 0 && !m_extension_data.empty()) return false;
    if (!m_scan_pubkey.IsFullyValid() || !m_scan_pubkey.IsCompressed()) return false;
    if (!m_spend_pubkey.IsFullyValid() || !m_spend_pubkey.IsCompressed()) return false;
    return true;
}

std::optional<SilentPaymentsDestination> SilentPaymentsDestination::From(
    const CPubKey& scan_pubkey,
    const CPubKey& spend_pubkey,
    uint8_t version,
    std::span<const unsigned char> extension_data
) {
    SilentPaymentsDestination dest(version, scan_pubkey, spend_pubkey, extension_data);
    if (!dest.IsValid()) return std::nullopt;
    return dest;
}

Destination Destination::FromScript(const CScript& script)
{
    std::vector<valtype> vSolutions;
    TxoutType whichType = Solver(script, vSolutions);

    switch (whichType) {
    case TxoutType::PUBKEY: {
        CPubKey pubKey(vSolutions[0]);
        if (!pubKey.IsValid()) {
            return NonstandardScript(script);
        }
        return PubKeyDestination(pubKey);
    }
    case TxoutType::PUBKEYHASH: {
        return PKHash(uint160(vSolutions[0]));
    }
    case TxoutType::SCRIPTHASH: {
        return ScriptHash(uint160(vSolutions[0]));
    }
    case TxoutType::WITNESS_V0_KEYHASH: {
        WitnessV0KeyHash hash;
        std::copy(vSolutions[0].begin(), vSolutions[0].end(), hash.begin());
        return hash;
    }
    case TxoutType::WITNESS_V0_SCRIPTHASH: {
        WitnessV0ScriptHash hash;
        std::copy(vSolutions[0].begin(), vSolutions[0].end(), hash.begin());
        return hash;
    }
    case TxoutType::WITNESS_V1_TAPROOT: {
        WitnessV1Taproot tap;
        std::copy(vSolutions[0].begin(), vSolutions[0].end(), tap.begin());
        return tap;
    }
    case TxoutType::ANCHOR: {
        return PayToAnchor();
    }
    case TxoutType::WITNESS_UNKNOWN: {
        return WitnessUnknown{vSolutions[0][0], vSolutions[1]};
    }
    case TxoutType::NULL_DATA:
        return DataCarrier(script);
    case TxoutType::MULTISIG:
        return BareMultisig(script);
    case TxoutType::NONSTANDARD:
        return NonstandardScript(script);
    } // no default case, so the compiler can warn about missing cases
    AssertUnreachable();
}

namespace {
class CScriptVisitor
{
public:
    CScript operator()(const PKHash& keyID) const
    {
        return CScript() << OP_DUP << OP_HASH160 << ToByteVector(keyID) << OP_EQUALVERIFY << OP_CHECKSIG;
    }

    CScript operator()(const ScriptHash& scriptID) const
    {
        return CScript() << OP_HASH160 << ToByteVector(scriptID) << OP_EQUAL;
    }

    CScript operator()(const WitnessV0KeyHash& id) const
    {
        return CScript() << OP_0 << ToByteVector(id);
    }

    CScript operator()(const WitnessV0ScriptHash& id) const
    {
        return CScript() << OP_0 << ToByteVector(id);
    }

    CScript operator()(const WitnessV1Taproot& tap) const
    {
        return CScript() << OP_1 << ToByteVector(tap);
    }

    CScript operator()(const WitnessUnknown& id) const
    {
        return CScript() << CScript::EncodeOP_N(id.GetWitnessVersion()) << id.GetWitnessProgram();
    }
};
} // namespace

CScript StandardScript::GetScript() const
{
    return Visit(CScriptVisitor());
}

util::Expected<StandardScript, AddressError> StandardScript::FromScript(const CScript& script)
{
    const Destination dest{Destination::FromScript(script)};
    if (const auto* address = dest.GetIf<StandardScript>()) return *address;
    return util::Unexpected{AddressError{"Script does not correspond to an address"}};
}
