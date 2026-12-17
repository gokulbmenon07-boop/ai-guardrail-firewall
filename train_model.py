import joblib
from datasets import load_dataset
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report

print("Downloading dataset...")
dataset = load_dataset("deepset/prompt-injections")
X_train, y_train = dataset["train"]["text"], dataset["train"]["label"]
X_test, y_test = dataset["test"]["text"], dataset["test"]["label"]

vectorizer = TfidfVectorizer(ngram_range=(1, 3), max_features=5000)
X_train_vec = vectorizer.fit_transform(X_train)
X_test_vec = vectorizer.transform(X_test)

clf = RandomForestClassifier(n_estimators=100, random_state=42)
clf.fit(X_train_vec, y_train)

preds = clf.predict(X_test_vec)
print("\n--- Classification Report ---")
print(classification_report(y_test, preds))

joblib.dump(vectorizer, "tfidf_vectorizer.joblib")
joblib.dump(clf, "rf_injection_model.joblib")
print("Saved tfidf_vectorizer.joblib and rf_injection_model.joblib!")