
import json
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent

with open(ROOT / "model_features.json", encoding="utf-8") as file:
    model_info = json.load(file)

features = model_info["feature_names"]

output_folder = ROOT / "test_data"
output_folder.mkdir(exist_ok=True)

output_file = output_folder / "test_template.csv"

with open(output_file, "w", newline="", encoding="utf-8") as file:
    writer = csv.writer(file)
    writer.writerow(features + ["label"])

print("Dataset template created successfully.")
print("Model features:", len(features))
print("Saved to:", output_file)
