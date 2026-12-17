
import pandas as pd

# Load URL dataset
data = pd.read_csv(
    'datasets/PhiUSIIL_Phishing_URL_Dataset.csv'
)

print("First 5 Rows:")
print(data.head())

print("\nDataset Shape:")
print(data.shape)

print("\nColumn Names:")
print(data.columns.tolist())

print("\nMissing Values:")
print(data.isnull().sum())

print("\nLabel Distribution:")
print(data['label'].value_counts())

print("\nLabel Meaning:")
print("0 = Phishing URL")
print("1 = Legitimate URL")

print("\nData Types:")
print(data.dtypes)

print("\nDuplicate Records:")
print(data.duplicated().sum())

print("\nDataset Checking Completed!")
