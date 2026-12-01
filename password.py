
import math
import string
import secrets

COMMON_PASSWORDS = {
    '123456', 'password', 'admin', '123456789',
    '12345', 'qwerty', 'abcd', 'password1',
    'letmein', 'welcome', 'monkey', 'iloveyou',
    '111111', 'abc123', '00000000'
}

USED_PASSWORDS = [
    "Password@123",
    "Welcome@2026",
    "Admin@456"
]

def calculate_entropy(password: str) -> float:     ##to calculate entropy
    charset = 0

    if any(c.islower() for c in password):
        charset += 26

    if any(c.isupper() for c in password):
        charset += 26

    if any(c.isdigit() for c in password):
        charset += 10

    if any(c in string.punctuation for c in password):
        charset += len(string.punctuation)

    if any(c.isspace() for c in password):
        charset += 1

    if charset == 0:
        return 0

    entropy = len(password) * math.log2(charset)
    return round(entropy, 2)

def has_repeated_characters(password: str) -> bool:   # to detect repeated characters
    for i in range(len(password) - 3):

        if (password[i] == password[i+1] ==
                password[i+2] == password[i+3]):
            return True

    return False


def has_sequential_pattern(password: str) -> bool:    # detect sequence of patterns

    patterns = [
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm"
    ]
    password = password.lower()

    for pattern in patterns:
        for i in range(len(pattern) - 3):

            sequence = pattern[i:i+4]

            if sequence in password:
                return True

            if sequence[::-1] in password:
                return True

    return False


def score_password(password: str) -> dict:     # Main password evaluation 

    score = 0
    length = len(password)
    entropy = calculate_entropy(password)
    
    suggestions = []

    if not password:
        return {
            "length": 0,
            "entropy": 0,
            "score": 0,
            "verdict": "Weak",
            "unique": False,
            "suggestions": ["Enter a password."]
        }
    
    unique = is_unique_password(password)

    if length >= 8:
        score += 20
    else:
        suggestions.append("Use at least 8 characters.")

    if length >= 12:
        score += 10
    else:
        suggestions.append("Use at least 12 characters.")

    if any(c.islower() for c in password):
        score += 10
    else:
        suggestions.append("Add lowercase letters.")

    if any(c.isupper() for c in password):
        score += 10
    else:
        suggestions.append("Add uppercase letters.")

    if any(c.isdigit() for c in password):
        score += 10
    else:
        suggestions.append("Add numbers.")

    if any(c in string.punctuation for c in password):
        score += 10
    else:
        suggestions.append("Add special characters.")

    if entropy >= 50:
        score += 20
    else:
        suggestions.append("Increase password length and unpredictability.")

    if password.casefold() in COMMON_PASSWORDS:
        score = max(0, score - 40)
        suggestions.append("Avoid commonly used passwords.")

    if has_repeated_characters(password):
        score = max(0, score - 15)
        suggestions.append("Avoid excessive character repetition.")

    if has_sequential_pattern(password):
        score = max(0, score - 15)
        suggestions.append("Avoid predictable sequences.")

    if score < 40:
        strength = "Weak"

    elif score < 60:
        strength = "Moderate"

    elif score < 80:
        strength = "Strong"

    else:
        strength = "Very Strong"

    return {
        "length": length,
        "entropy": entropy,
        "score": score,
        "verdict": strength,
        "suggestions": suggestions,
        "unique": unique
    }


def generate_password(length=16):

    if length < 4:
        raise ValueError("Password length must be at least 4.")

    characters = (
        string.ascii_letters +
        string.digits +
        string.punctuation
    )

    password = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(string.punctuation)
    ]

    for _ in range(length - 4):
        password.append(secrets.choice(characters))

    secrets.SystemRandom().shuffle(password)

    return ''.join(password)

def is_unique_password(password):
        return password.casefold() not in {
        p.casefold() for p in USED_PASSWORDS
    }

def suggest_stronger_password(password, result):
    if not result["unique"]:
        return generate_password()

    if result["score"] < 80:
        return generate_password()

    return "Your password is already strong!"

def main():

    print("\n PASSWORD STRENGTH CHECKER ")

    password = input("Enter a password to check: ")

    result = score_password(password)

    print("\n Analysing Passwords")

    print("Length:", result["length"])
    print("Entropy:", result["entropy"], "bits")
    print("Score:", result["score"], "/100")
    print("Strength:", result["verdict"])
    print(f"Unique: {result['unique']}")

    print("\n SUGGESTIONS")

    if result["suggestions"]:

        for suggestion in result["suggestions"]:
            print("-", suggestion)

    else:
        print(" No issues detected by these checks.")
        
    suggestion = suggest_stronger_password(password, result)
    print("Suggested Password:", suggestion)

if __name__ == "__main__":
    main()
