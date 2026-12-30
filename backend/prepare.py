import pandas as pd

df = pd.read_csv("PhiUSIIL_Phishing_URL_Dataset.csv", encoding="utf-8-sig")
df = df[["URL", "label"]].rename(columns={"URL": "url"})
df["label"] = 1 - df["label"]   # 1 = phishing, 0 = safe
df.to_csv("urls.csv", index=False)
print(df["label"].value_counts())