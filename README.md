# Password Checker

A small command-line tool that rates how strong a password is and explains why.
Written in pure Python with no dependencies.

## Features

- **Entropy estimate** based on length and character variety
- **Pattern detection**: common passwords (including `P@ssw0rd`-style substitutions),
  sequences like `abcd` / `4321`, keyboard walks like `qwer`, and repeated characters
- **Crack-time estimate** for an offline attack at 10 billion guesses per second
- **Breach check (optional)** against [Have I Been Pwned](https://haveibeenpwned.com/Passwords)
  using k-anonymity: only the first 5 characters of the password's SHA-1 hash are sent
- **Private by design**: input is hidden while typing and the password is never printed or saved
- JSON output for scripting

## Usage

Requires Python 3.9+.

```bash
git clone https://github.com/Mahanfx84/password-checker.git
cd password-checker

python -m password_checker            # type a password (hidden)
python -m password_checker --pwned    # also check known data breaches
python -m password_checker --json     # machine-readable output
```

## How the score works

| Score | Label       | Entropy after penalties |
|-------|-------------|-------------------------|
| 0     | Very weak   | < 28 bits               |
| 1     | Weak        | 28–35 bits              |
| 2     | Fair        | 36–59 bits              |
| 3     | Strong      | 60–79 bits              |
| 4     | Very strong | 80+ bits                |

The starting entropy is `length × log2(pool size)`. Common passwords are capped at 10 bits,
sequences cut it by 25%, and repeated characters by 15%. A password found in a breach is
always scored 0.

This is an educational estimate. Real attackers use smarter dictionaries, so treat the score
as a guide, and use a password manager for anything important.

## Running the tests

```bash
python -m unittest -v
```

## License

MIT, see [LICENSE](LICENSE).
