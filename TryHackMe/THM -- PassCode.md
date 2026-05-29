---
tags:
  - CTF
  - TryHackMe
  - writeup
  - web3
  - blockchain
  - solidity
  - smart-contract
  - ethereum
  - storage-reading
  - foundry
  - cast
difficulty: Easy
platform: TryHackMe
date: 2026-04-03
status: Pwned ✅
flags:
  flag: "THM{web3_h4ck1ng_code}"
---

# PassCode — TryHackMe

---

## Summary

An introductory Web3/blockchain smart contract challenge. A Solidity contract stores a flag, a passcode (`code`), and an unlock mechanism. The `code` variable is marked `private`, but on the blockchain all storage is publicly readable. Using Foundry's `cast storage` command to read the contract's storage slots reveals the numeric passcode. Calling the `unlock()` function with the discovered code sets `unlock_flag` to true, after which `getFlag()` returns the flag. The core lesson: "private" in Solidity only restricts access from other contracts, not from external observers.

---

## Flags

| Flag | Value |
|------|-------|
| Flag | `THM{web3_h4ck1ng_code}` |

---

## Contract Analysis

The challenge provides the Solidity source code:

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

contract Challenge {
    string private secret = "THM{}";
    bool private unlock_flag = false;
    uint256 private code;
    string private hint_text;

    constructor(string memory flag, string memory challenge_hint, uint256 challenge_code) {
        secret = flag;
        code = challenge_code;
        hint_text = challenge_hint;
    }

    function hint() external view returns (string memory) {
        return hint_text;
    }

    function unlock(uint256 input) external returns (bool) {
        if (input == code) {
            unlock_flag = true;
            return true;
        }
        return false;
    }

    function isSolved() external view returns (bool) {
        return unlock_flag;
    }

    function getFlag() external view returns (string memory) {
        require(unlock_flag, "Challenge not solved yet");
        return secret;
    }
}
```

### Key Observations

- `code` is `private` but stored on-chain (readable by anyone)
- `unlock()` compares user input against `code`, sets `unlock_flag = true` on match
- `getFlag()` requires `unlock_flag == true` to return the flag
- No access control on `unlock()` (anyone can call it)

---

## Step 1 — Reading Contract Storage

Solidity `private` only means other contracts cannot call or read the variable. The underlying blockchain storage is **always public**. Every state variable occupies a storage slot that can be read directly.

**Storage slot layout:**
- Slot 0: `secret` (string, dynamic)
- Slot 1: `unlock_flag` (bool)
- Slot 2: `code` (uint256)
- Slot 3: `hint_text` (string, dynamic)

Using Foundry's `cast` tool to read slot 2 (the `code`):

```bash
cast storage <CONTRACT_ADDRESS> 2 --rpc-url <RPC_URL>
```

This returns the hex value of the stored `code`. Convert to decimal:

```bash
cast to-dec <HEX_VALUE>
```

> [!tip] **Foundry's cast Tool**
> `cast` is part of the Foundry toolkit for Ethereum development. `cast storage` reads raw storage slots from deployed contracts. `cast call` invokes view functions. `cast send` submits transactions. Install via `curl -L https://foundry.paradigm.xyz | bash && foundryup`.

---

## Step 2 — Unlocking the Contract

Call `unlock()` with the discovered passcode:

```bash
cast send <CONTRACT_ADDRESS> "unlock(uint256)" <PASSCODE_VALUE> --rpc-url <RPC_URL> --private-key <PRIVATE_KEY>
```

Verify:

```bash
cast call <CONTRACT_ADDRESS> "isSolved()" --rpc-url <RPC_URL>
# Returns: true
```

---

## Step 3 — Retrieving the Flag

```bash
cast call <CONTRACT_ADDRESS> "getFlag()" --rpc-url <RPC_URL>
```

Decode the hex output to ASCII to get:

```
THM{web3_h4ck1ng_code}
```

---

## Attack Chain Summary

```
Review Solidity source → identify private uint256 code variable
  → cast storage reads slot 2 → reveals numeric passcode
  → cast send unlock(passcode) → unlock_flag = true
  → cast call getFlag() → THM{web3_h4ck1ng_code}
```

---

## Key Concepts

**"Private" Variables on the Blockchain Are Not Private**

The `private` keyword in Solidity prevents other smart contracts from reading a variable through the contract's interface. However, all blockchain data is stored in a public, distributed ledger. Anyone can read any storage slot of any contract using tools like `cast storage`, `web3.eth.getStorageAt()`, or block explorers. This is a fundamental property of blockchain architecture: transparency is a feature, not a bug. Sensitive data (passwords, secret keys, answers) should never be stored on-chain, even in "private" variables.

**Solidity Storage Layout**

Solidity packs state variables into 256-bit (32-byte) storage slots sequentially. Simple types like `uint256`, `address`, and `bool` occupy predictable slots (slot 0, 1, 2, etc. in declaration order). Dynamic types like `string` and `bytes` use a pointer in the sequential slot with actual data at `keccak256(slot_number)`. Understanding this layout is essential for reading contract state directly from storage.

**Smart Contract Security Fundamentals**

Smart contracts are immutable once deployed, meaning vulnerabilities cannot be patched without redeploying (and migrating state). This makes pre-deployment security review critical. Common smart contract vulnerabilities include: storing secrets on-chain (this room), reentrancy attacks (recursive calls draining funds), integer overflow/underflow, missing access controls, and front-running (reading pending transactions from the mempool).

---

## Lessons Learned

1. **Never store secrets on the blockchain.** Even `private` variables are publicly readable. Any value stored on-chain (passwords, encryption keys, answers) can be extracted by anyone who knows the storage slot layout. Use off-chain oracles or commit-reveal schemes for sensitive data.

2. **Foundry/cast is the essential Web3 pentesting toolkit.** `cast storage` for reading state, `cast call` for view functions, `cast send` for transactions, and `cast to-dec`/`cast to-ascii` for data conversion. These commands cover 90% of smart contract CTF interactions.

3. **Smart contract security requires understanding the EVM, not just Solidity.** The Solidity language abstracts away the Ethereum Virtual Machine, but exploits often target the EVM layer directly (storage layout, gas mechanics, transaction ordering). Reading the bytecode and storage is a fundamentally different skill from reading the source code.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| Foundry (`cast`) | Storage reading, function calls, transaction submission |
| Solidity source review | Contract logic analysis |
| `cast storage` | Direct storage slot reading (bypassing `private`) |
| `cast send` / `cast call` | Contract interaction (unlock + getFlag) |

---

*TryHackMe — PassCode | Pwned*
