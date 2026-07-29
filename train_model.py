import sys, io

# Fix Windows console encoding for emoji/unicode characters
if sys.stdout.encoding != 'utf-8':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
if sys.stderr.encoding != 'utf-8':
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

import os
import pandas as pd
import joblib
import time
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from sklearn.linear_model import LogisticRegression
from sklearn.feature_extraction.text import TfidfVectorizer
import warnings
warnings.filterwarnings("ignore")

# === Configuration ===
MAX_FEATURES = 30000        # fewer features = much faster
NGRAM_RANGE = (2, 4)        # bi-gram to four-gram
TEST_SIZE = 0.2
SAVE_PATH = "phishguard.model"

print("\n┌────────────────────────────────────────────────────────────┐")
print("│    PHISHGUARD AI — FAST LOGISTIC REGRESSION TRAINER        │")
print("└────────────────────────────────────────────────────────────┘\n")

# === Helper ===
def green(txt): return f"\033[92m{txt}\033[0m"
def red(txt):   return f"\033[91m{txt}\033[0m"

# === Step 1: Scan for CSVs ===
print("🔎 Scanning for CSV files...")
csv_files = [f for f in os.listdir() if f.lower().endswith(".csv")]
print("📂 Found CSV files:", csv_files)
frames = []

def map_label(v):
    if pd.isna(v): return None
    s = str(v).lower().strip()
    return 0 if s in {"benign", "legitimate", "safe", "good", "normal", "clean"} else 1

# === Step 2: Load & merge datasets ===
for f in csv_files:
    try:
        df = pd.read_csv(f, encoding="utf-8", on_bad_lines="skip")
    except:
        df = pd.read_csv(f, encoding="latin1", on_bad_lines="skip")

    # Special handling for verified_online.csv (PhishTank data)
    if "verified_online.csv" in f.lower():
        if "url" in df.columns:
            frame = pd.DataFrame()
            frame["url"] = df["url"].astype(str).str.strip()
            frame["label"] = 1
            frames.append(frame)
            print(green(f"[OK] Loaded {len(frame):,} rows from {f} (Forced Phishing)"))
            continue

    url_col = next((c for c in df.columns if any(x in c.lower() for x in ["url", "link", "domain", "host"])), None)
    label_col = next((c for c in df.columns if any(x in c.lower() for x in ["label", "type", "class", "category", "target"])), None)

    if not url_col:
        print(red(f"⚠️  Skipping {f}: no URL column"))
        continue

    frame = pd.DataFrame()
    frame["url"] = df[url_col].astype(str).str.strip()
    if label_col:
        frame["label"] = df[label_col].apply(map_label)
    else:
        frame["label"] = 1 if "phish" in f.lower() or "malicious" in f.lower() else 0

    frame.dropna(subset=["label"], inplace=True)
    frames.append(frame)
    print(green(f"[OK] Loaded {len(frame):,} rows from {f}"))

if not frames:
    print(red("❌ No valid datasets found. Exiting."))
    raise SystemExit(1)

data = pd.concat(frames, ignore_index=True)
data.drop_duplicates(subset=["url", "label"], inplace=True)
print(f"✅ Combined dataset → {len(data):,} rows\n")

# === Step 3: Vectorization ===
X = data["url"].astype(str)
y = data["label"].astype(int)

print("🧠 Vectorizing URLs (TF-IDF)...")
vectorizer = TfidfVectorizer(analyzer="char", ngram_range=NGRAM_RANGE, max_features=MAX_FEATURES)
X_vec = vectorizer.fit_transform(X)
print(green(f"[OK] Vectorized shape → {X_vec.shape}\n"))

# === Step 4: Split Data ===
X_train, X_test, y_train, y_test = train_test_split(
    X_vec, y, test_size=TEST_SIZE, stratify=y, random_state=42
)

# === Step 5: Train Logistic Regression ===
print(green("[TRAIN] Training Logistic Regression model..."))
start = time.time()
model = LogisticRegression(max_iter=500, class_weight="balanced", solver="lbfgs", n_jobs=-1)
model.fit(X_train, y_train)
elapsed = time.time() - start
print(green(f"[DONE] Training finished in {elapsed:.2f} seconds\n"))

# === Step 6: Evaluate ===
y_pred = model.predict(X_test)
acc = accuracy_score(y_test, y_pred)
print("┌────────────────────────────────────────────────────────────┐")
print("│               MODEL PERFORMANCE SUMMARY                   │")
print("└────────────────────────────────────────────────────────────┘")
print(f"   Accuracy : {acc:.4f}")
print("──────────────────────────────────────────────────────────────")
print(classification_report(y_test, y_pred, digits=4))
print("──────────────────────────────────────────────────────────────")
print(green(f"⏱ Training Time : {elapsed:.2f} seconds\n"))

# === Step 7: Save Model ===
bundle = {"model": model, "vectorizer": vectorizer}
joblib.dump(bundle, SAVE_PATH)
print(green(f"[SAVE] Model saved successfully → {SAVE_PATH}\n"))
print(green("[✔] PhishGuard AI training completed.\n"))
