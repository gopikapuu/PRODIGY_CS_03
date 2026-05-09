# 🔐 PASSWD::STRENGTH — Security Console

A dark-themed, security-console-style **Password Strength Analyser** built in Python with a `tkinter` + `customtkinter` GUI.

Analyses passwords in real-time across 8 security criteria, calculates entropy bits, estimates brute-force crack time, and provides specific, actionable feedback on every weakness.

---

## ✨ Features

- ⚡ **Real-time analysis** — results update as you type
- 🔒 **8 security criteria** checked simultaneously
- 📊 **Entropy calculation** — mathematical randomness score
- 🔣 **Symbol pool size** — unique characters in play
- ⏱️ **Crack time estimate** — at 10 billion guesses/second
- ⚠️ **Targeted feedback** — only failed criteria surface as suggestions
- 👁️ **Show/hide toggle** — reveal password while typing
- 🛡️ **Breach list check** — flags passwords from known leaks
- 🖥️ **100% local** — nothing is ever transmitted or stored

---

## 🧠 Security Criteria

| # | Criterion | Requirement |
|---|---|---|
| 1 | Min. length | 8+ characters |
| 2 | Strong length | 12+ characters |
| 3 | Uppercase | Contains A–Z |
| 4 | Lowercase | Contains a–z |
| 5 | Digits | Contains 0–9 |
| 6 | Symbols | `!@#$%^&*` etc. |
| 7 | No repeats | No 3+ identical chars in a row |
| 8 | Not common | Not in known data breach list |

---

## 📊 Strength Levels

| Level | Criteria met | Colour |
|---|---|---|
| CRITICAL | ≤ 25% | 🔴 Red |
| VERY WEAK | ≤ 40% | 🔴 Red |
| WEAK | ≤ 55% | 🟡 Amber |
| MODERATE | ≤ 70% | 🟢 Chartreuse |
| STRONG | ≤ 87% | 🟢 Green |
| FORTRESS | 100% | 🔵 Blue |

---

## 🚀 Getting Started

### Requirements

- Python 3.8 or higher
- `customtkinter` library

### Installation

```bash
# Clone the repository
git clone https://github.com/your-username/PRODIGY_CS_03.git
cd PRODIGY_CS_03

# Install dependency
pip install customtkinter
```

### Run

```bash
python password_strength.py
```

---

## 📁 Project Structure

```
PRODIGY_CS_03/
├── password_strength.py   # Main application
├── README.md              # Project documentation
└── .gitignore
```

---

## 💡 How It Works

### Entropy Formula

```
entropy_bits = password_length × log₂(symbol_pool_size)
```

Where `symbol_pool_size` is the number of unique character types used:

| Character set | Pool size |
|---|---|
| Lowercase a–z | +26 |
| Uppercase A–Z | +26 |
| Digits 0–9 | +10 |
| Special characters | +32 |

### Crack Time Estimate

```
crack_time = 2^entropy_bits / 10,000,000,000 guesses per second
```

Higher entropy = exponentially longer crack time.

### Example

```
Password : Tr0ub4dor&3
Pool     : 94  (lower + upper + digits + special)
Entropy  : 72 bits
Crack    : ~149 years at 10B guesses/sec
Strength : FORTRESS
```

---

## ⚠️ Disclaimer

This tool is for **educational purposes**. It helps users understand what makes passwords strong, but no tool can guarantee absolute security. Always use a reputable password manager for generating and storing passwords.

---

## 📄 License

This project is open source and available under the [MIT License](LICENSE).

---

## 🙌 Author

Built as part of the **Prodigy InfoTech Cybersecurity Internship** — Task 03.

> GitHub: [github.com/your-username/PRODIGY_CS_03](https://github.com/your-username/PRODIGY_CS_03)
