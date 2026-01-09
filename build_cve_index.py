#!/usr/bin/env python3
"""
Builds an index mapping product and vendor names to lists of CVE IDs for fast lookup.
"""
import json
from pathlib import Path
from collections import defaultdict

def build_cve_index():
    data_dir = Path("data")
    cves_dir = data_dir / "cves"
    index = defaultdict(set)
    total_files = 0
    total_cves = 0

    print("Building CVE index...")
    if not cves_dir.exists():
        print("CVE directory not found.")
        return

    for year_dir in cves_dir.iterdir():
        if not year_dir.is_dir() or not year_dir.name.isdigit():
            continue
        for subdir in year_dir.iterdir():
            if not subdir.is_dir():
                continue
            for cve_file in subdir.glob("*.json"):
                total_files += 1
                try:
                    with open(cve_file, 'r', encoding='utf-8') as f:
                        cve_data = json.load(f)
                    # Extract CVE ID
                    cve_id = None
                    try:
                        # Try newer CVE 5.1 format first
                        cve_id = cve_data.get("cveMetadata", {}).get("cveId")
                        if not cve_id:
                            # Try legacy format
                            cve_id = cve_data["containers"]["cna"]["x_legacyV4Record"]["CVE_data_meta"]["ID"]
                    except Exception:
                        pass
                    if not cve_id:
                        continue
                    total_cves += 1
                    # Index product and vendor from affected
                    affected = cve_data.get("containers", {}).get("cna", {}).get("affected", [])
                    for entry in affected:
                        product = entry.get("product", "").strip().lower()
                        vendor = entry.get("vendor", "").strip().lower()
                        if product and product != "n/a":
                            index[product].add(cve_id)
                        if vendor and vendor != "n/a":
                            index[vendor].add(cve_id)
                except Exception as e:
                    print(f"Error parsing {cve_file}: {e}")

    # Convert sets to sorted lists
    index = {k: sorted(list(v)) for k, v in index.items()}
    out_file = data_dir / "cve_index.json"
    with open(out_file, 'w', encoding='utf-8') as f:
        json.dump(index, f, indent=2)
    print(f"Index written to {out_file}.")
    print(f"Indexed {len(index)} products/vendors from {total_files} files, {total_cves} CVEs.")

if __name__ == "__main__":
    build_cve_index()