---
tags:
  - CTF
  - TryHackMe
  - writeup
  - RSA
  - crypto
  - asymmetric-encryption
  - number-theory
difficulty: Easy-Medium
platform: TryHackMe
date: 2026-03-25
status: Pwned ✅
flags:
  flag: THM{Just_s0m3_small_amount_of_RSA!}
---

# RSA-Fermat-Factorization — TryHackMe

## Challenge Summary

> [!note] Observation
> We intercepted a communication between Cipher and some associates: Rivest, Shamir and Adleman. Recover the secret key from the file.

The names are the hint — **R**ivest, **S**hamir, **A**dleman = RSA.

---

## The Vulnerability

The key generation code contained a fatal flaw in how `q` was chosen:

```python
def primo(n):
    n += 2 if n & 1 else 1
    while not isPrime(n):
        n += 2
    return n

p = getPrime(1024)
q = primo(p)        # <-- q is the NEXT prime after p
```

Instead of generating `q` independently and randomly, `primo()` finds the **next available prime after p**. This means:

- `p` and `q` are extremely close together
- `p ≈ q ≈ √n`
- The difference `q - p` is tiny (just 170 in this case)

---

## Why This Is Dangerous — Fermat's Factorization

Fermat's factorization theorem states that any odd integer `n` can be written as:

```
n = a² - b²  =  (a+b)(a-b)
```

Where `a = (p+q)/2` and `b = (q-p)/2`.

When `p` and `q` are close, `a ≈ √n`, so we can find the factorization by:

1. Start with `a = ⌈√n⌉`
2. Compute `b² = a² - n`
3. Check if `b²` is a perfect square
4. If not, increment `a` and repeat
5. When `b²` is a perfect square → `p = a-b`, `q = a+b`

When `p` and `q` are far apart this takes an astronomically long time. When they're close (as here), it terminates in **a handful of iterations**.

---

## The Attack

```python
from math import isqrt
from Crypto.Util.number import inverse, long_to_bytes

n = 15956250162063169819282947443743274370048643274416742655348817823973383829364700573954709256391245826513107784713930378963551647706777479778285473302665664446406061485616884195924631582130633137574953293367927991283669562895956699807156958071540818023122362163066253240925121801013767660074748021238790391454429710804497432783852601549399523002968004989537717283440868312648042676103745061431799927120153523260328285953425136675794192604406865878795209326998767174918642599709728617452705492122243853548109914399185369813289827342294084203933615645390728890698153490318636544474714700796569746488209438597446475170891

c = 3591116664311986976882299385598135447435246460706500887241769555088416359682787844532414943573794993699976035504884662834956846849863199643104254423886040489307177240200877443325036469020737734735252009890203860703565467027494906178455257487560902599823364571072627673274663460167258994444999732164163413069705603918912918029341906731249618390560631294516460072060282096338188363218018310558256333502075481132593474784272529318141983016684762611853350058135420177436511646593703541994904632405891675848987355444490338162636360806437862679321612136147437578799696630631933277767263530526354532898655937702383789647510

e = 0x10001

# Step 1: Fermat factorization
a = isqrt(n)
if a * a < n:
    a += 1

while True:
    b2 = a * a - n
    b = isqrt(b2)
    if b * b == b2:
        break
    a += 1

p = a - b
q = a + b
assert p * q == n
print(f"p = {p}")
print(f"q = {q}")

# Step 2: Recover private key and decrypt
d = inverse(e, (p-1)*(q-1))
m = pow(c, d, n)
flag = long_to_bytes(m)
print(f"Flag: {flag.decode()}")
```

### Result

```
p = 126318051608086363086436167670344263394080470820595614431601340322770842077281561270430546458181927047035107171495443733059446197321213039114058879074116435004275746677895184166416072439425851436685237749376105428613752816760479906270662609845420347955146870576553890171297646523338757410772905372711647921869

q = 126318051608086363086436167670344263394080470820595614431601340322770842077281561270430546458181927047035107171495443733059446197321213039114058879074116435004275746677895184166416072439425851436685237749376105428613752816760479906270662609845420347955146870576553890171297646523338757410772905372711647922039

Flag: THM{Just_s0m3_small_amount_of_RSA!}
```

> [!note] Observation
> Note: `q - p = 170` — found in just a few Fermat iterations despite 1024-bit primes.

---

## Key Takeaways

### What Makes RSA Secure
- `p` and `q` must be **independently and randomly generated**
- They should be **far apart** — large `|p - q|`
- They should be **roughly the same bit length** but not close in value

### What Breaks RSA
| Weakness | Attack |
|----------|--------|
| `p` and `q` too close | Fermat factorization |
| Small `e` with small message | Low exponent attack |
| Same `n` reused with different `e` | Common modulus attack |
| Small `d` | Wiener's attack |
| `p-1` is smooth | Pollard's p-1 algorithm |

### Detection Pattern in CTF Code
Watch for any prime generation that does:
```python
q = next_prime(p)       # dangerous
q = primo(p)            # dangerous  
q = getPrime(1024) | 1  # might be ok but check gap
```

Any function that **derives q from p** rather than generating it independently is a red flag.

> [!tip] CTF RSA Red Flag Pattern
> In CTF challenges, always check how `q` is generated. If `q` is derived from `p` (next_prime, p+offset, or any deterministic function of p), Fermat factorization will crack it in seconds regardless of key size.

---

## Tools

> [!warning] Use isqrt, Not math.sqrt
> Never use `math.sqrt()` for RSA factorization -- floating point precision loss on large integers will give wrong results. Always use `math.isqrt()` (Python 3.8+) for exact integer square roots.

- **Python `math.isqrt`** — integer square root, no floating point errors
- **pycryptodome** — `from Crypto.Util.number import inverse, long_to_bytes`
- **RsaCtfTool** — automates many RSA attacks including Fermat: `python3 RsaCtfTool.py --attack fermat`

---

## References

- [Fermat's Factorization Method - Wikipedia](https://en.wikipedia.org/wiki/Fermat%27s_factorization_method)
- [RSA Security Requirements - NIST SP 800-56B](https://csrc.nist.gov/publications/detail/sp/800-56b/rev-2/final)
- [CryptoHack - RSA challenges](https://cryptohack.org/)
---

## Lessons Learned

**SSH key hygiene** — private keys with weak permissions or left in accessible locations enable lateral movement.

---

*TryHackMe — RSA-Fermat-Factorization | Pwned*
