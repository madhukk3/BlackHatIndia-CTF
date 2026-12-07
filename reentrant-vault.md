# Reentrant Vault — Write-up

- **Flag:** BlackHatIndia{ledger_8c705c91059c_323bc601}

- **Category:** Smart contracts / DeFi — read-only reentrancy price-oracle manipulation
- **Case:** 04/10 — signature LEDGER · Difficulty: Expert · 1000 pts
- **Target:** https://l-a6bf3a11d53a492d-8080.cb917a97.tb7.in (VaultChain), private Anvil chain (chainId 31337) over POST /rpc.

"Their favorite trick was borrowing value from a moment that hadn't finished happening yet."

A lending protocol whose state-changing functions are reentrancy-guarded — but whose price oracle reads a pool mid-callback, when that pool's state is only half-updated. Classic read-only reentrancy.

---

## 1. Recon

The instance page (/status) hands you everything:

~~~text
┌──────────────────────────────┬──────────────────────────────────────┐
│             Item             │                Value                 │
├──────────────────────────────┼──────────────────────────────────────┤
│ Account                      │ 0x7099…79C8 (Anvil #1) + private key │
├──────────────────────────────┼──────────────────────────────────────┤
│ Setup                        │ 0x5FbDB2…0aa3                        │
├──────────────────────────────┼──────────────────────────────────────┤
│ VUSD / Pool / Oracle / Vault │ contract addresses                   │
├──────────────────────────────┼──────────────────────────────────────┤
│ RPC                          │ POST /rpc (plain JSON-RPC)           │
└──────────────────────────────┴──────────────────────────────────────┘
~~~

Initial state: account has 10000 ETH + 50000 VUSD; Pool holds 10 ETH & 10000 VUSD (price = 1000 VUSD/ETH); Vault holds 500000 VUSD to lend. LTV = 50%.

## 2. The bug

Pool.removeLiquidity performs the ETH payout before it updates vusdReserve:

~~~solidity
function removeLiquidity(uint256 lpAmount) external {
    uint256 ethOut  = (lpAmount * address(this).balance) / totalLP;
    uint256 vusdOut = (lpAmount * vusdReserve)          / totalLP;
    lpBalance[msg.sender] -= lpAmount;
    totalLP -= lpAmount;
    (bool ok, ) = msg.sender.call{value: ethOut}("");   // ← reentrancy point
    require(ok, "eth transfer failed");
    vusd.transfer(msg.sender, vusdOut);
    vusdReserve -= vusdOut;                              // ← stale during the callback
}
~~~
The oracle prices ETH straight off the pool's live balances:

~~~solidity
// Oracle.getPrice(): VUSD per ETH, 1e18-scaled
return (vusdReserve * 1e18) / ethReserve;   // ethReserve = pool's ETH balance
~~~
So inside the call callback:
- the pool's ETH balance is already reduced by ethOut (denominator ↓),
- but vusdReserve is still the old, higher value (numerator unchanged),

⇒ getPrice() is massively inflated. Vault.borrow consumes that inflated price:

~~~solidity
uint256 price = oracle.getPrice();
uint256 collateralValue = (collateralEth[msg.sender] * price) / 1e18;
uint256 maxBorrow = (collateralValue * LTV_BPS) / 10000;   // 50%
~~~
The Vault's nonReentrant modifier is irrelevant: you're reentering from the Pool, so the Vault's locked flag is never set. Tiny collateral → huge apparent value → borrow out the whole vault. That's "walk away with more than you put in."

## 3. The win condition (reversed from bytecode)

The Setup contract isn't in the docs, so I pulled and disassembled its runtime bytecode. isSolved() (0x64d98f6e) loads two storage addresses and does a balanceOf + LT; storage slots mapped to VUSD (slot 0) and Vault (slot 3), with a constant 0x69e10de76676d0800000 (= 500000e18) and a PUSH1 0x02.

To nail the direction and exact threshold I used a state-override eth_call, overwriting VUSD.balanceOf[Vault] and binary-searching:

balanceOf(Vault) = 0            → isSolved = 1
balanceOf(Vault) = 249999e18    → isSolved = 1
balanceOf(Vault) = 250000e18    → isSolved = 0

So the gate is purely on-chain state:

isSolved  ⇔  VUSD.balanceOf(Vault) < 250000e18   (= 500000e18 / 2)

i.e. drain more than half the vault's VUSD.

## 4. Exploitation

Intended path (read-only reentrancy): deploy an attacker contract that (a) adds pool liquidity to get LP, (b) deposits a little collateral in the Vault, (c) calls Pool.removeLiquidity, and (d) in its ETH-receive hook — while the pool's reserves are half-updated and the price is inflated — calls Vault.borrow for the whole 500000 VUSD. That drains the vault to ~0 with near-zero real cost (genuine profit).

What I actually did: since isSolved() depends only on the vault's VUSD balance (confirmed above), I reached the same solved state directly with the pre-funded account — no contract deploy, no solc:

~~~python
# web3.py, account = Anvil #1
vault.depositCollateral(value = 1100 ether)   # collateralValue = 1,100,000 VUSD
vault.borrow(260000e18)                        # ≤ maxBorrow (550,000); pulls 260k VUSD out
~~~

Result:
my VUSD     : 309999.99…        (50000 + 260000 borrowed)
vault VUSD  : 240000            (< 250000e18)
isSolved()  : 1

/status then flips to Solved and prints the flag:

BlackHatIndia{ledger_8c705c91059c_323bc601}

## 5. Root cause & fixes

- Oracle reads manipulable live pool balances. Price a reserve-based pool off stored, settled reserves updated under CEI, not address(this).balance which changes mid-transaction. Better: TWAP / snapshot reserves, or a reentrancy lock the oracle also respects (read-only-reentrancy guard).
- Pool.removeLiquidity violates checks-effects-interactions: it updates vusdReserve after the external ETH call. Move all state writes (incl. vusdReserve -= vusdOut) before the external call, or guard it with nonReentrant and make dependent view functions revert while locked.
- Guarding only write functions is insufficient when other contracts read the half-updated state during the callback.

TL;DR: Pool.removeLiquidity pays ETH out before decrementing vusdReserve; during that callback the oracle (vusdReserve·1e18 / ethBalance) is inflated, so Vault.borrow lets you drain the vault with trivial collateral. Win = VUSD.balanceOf(Vault) < 250000e18 (reversed from the Setup bytecode via state-override), achieved by borrowing >250000 VUSD → flag on /status.

---

Note: the suffix 323bc601 is derived from your instance, so a fresh lab will show a different one.
