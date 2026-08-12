import pandas as pd
import pickle
from concurrent.futures import ThreadPoolExecutor
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
 
from features import extract_features, FEATURE_NAMES
 
# 1. Load the dataset
df = pd.read_csv("data/urls.csv")
print(f"Loaded {len(df)} URLs ({df['label'].sum()} phishing, {(df['label']==0).sum()} legitimate)")
 
# 2. Convert every URL into its feature vector.
# extract_features now makes live DNS/HTTP checks per URL, so we run them
# in parallel with a thread pool — otherwise training could take several
# minutes for a few hundred URLs (each check has a timeout of a few seconds).
print("Extracting features (this does live DNS/HTTP checks, may take a minute)...")
with ThreadPoolExecutor(max_workers=20) as executor:
    feature_rows = list(executor.map(extract_features, df["url"]))
 
X = pd.DataFrame(feature_rows, columns=FEATURE_NAMES)
y = df["label"]
print("Feature extraction complete.")
 
# 3. Split into training and test sets
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
 
# 4. Train the model
model = RandomForestClassifier(n_estimators=200, random_state=42)
model.fit(X_train, y_train)
 
# 5. Evaluate
y_pred = model.predict(X_test)
print("\nAccuracy:", accuracy_score(y_test, y_pred))
print("\nClassification report:\n", classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))
print("Confusion matrix:\n", confusion_matrix(y_test, y_pred))
 
# 6. Show which features mattered most
importances = pd.Series(model.feature_importances_, index=FEATURE_NAMES).sort_values(ascending=False)
print("\nFeature importance:\n", importances)
 
# 7. Save the trained model to disk
with open("phishing_model.pkl", "wb") as f:
    pickle.dump(model, f)
 
print("\nModel saved to phishing_model.pkl")