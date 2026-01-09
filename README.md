# Attack Surface Analyzer

A comprehensive Python-based tool for analyzing software attack surfaces using Software Bill of Materials (SBOM) and vulnerability databases. This tool helps identify potential security vulnerabilities in software components by combining SBOM data with information from CVE, CWE, and CAPEC databases.

##  Features

- **SBOM Generation**: Support for multiple tools (Syft, SPDX-tools, CycloneDX)
- **Local Vulnerability Databases**: CVE, CWE, and CAPEC analysis 
- **Component-level Vulnerability Assessment**: Detailed analysis of each component
- **Advanced Risk Scoring**: Weighted scoring based on CVSS, CWE severity, and CAPEC likelihood
- **Comprehensive Reporting**: JSON and Markdown output formats
- **Semantic Versioning**: Accurate vulnerability matching using version ranges

##  Quick Start (Virtualenv)

```bash
# 1) Clone the repository
git clone <repository-url>
cd attacksurfacemodeling

# 2) Create and activate virtual environment
python -m venv venv              # (Linux/macOS: python3 -m venv venv)
venv\Scripts\Activate           # Windows
# source venv/bin/activate       # Linux/macOS

# 3) Install dependencies
pip install --upgrade pip
pip install -r requirements.txt

# 4) Download vulnerability databases (see "Data Download" below)

# 5) Build CVE index (once)
python build_cve_index.py

# 6) Run
python -m src.cli --help
```

##  Data Download

The tool requires vulnerability databases to function. Download them from the following sources:

### **CVE Database (Required)**
```bash
# Download CVE data from NVD
mkdir -p data/cves
cd data/cves

# Download CVE feeds (1999-2025)

git clone https://github.com/CVEProject/cvelistV5/tree/main/cves

```

### **CWE Database (Required)**
```bash
# Download CWE from MITRE
cd data
wget https://cwe.mitre.org/data/xml/cwec_v4.13.xml.zip
unzip cwec_v4.13.xml.zip
mv cwec_v4.13.xml cwe_list.xml
rm cwec_v4.13.xml.zip
```

### **CAPEC Database (Required)**
```bash
# Download CAPEC from MITRE
cd data
wget https://capec.mitre.org/data/xml/capec_v3.9.xml.zip
unzip capec_v3.9.xml.zip
mv capec_v3.9.xml capec_list.xml
rm capec_v3.9.xml.zip
```

### **Build CVE Index (Required)**
```bash
# After downloading all data, build the CVE index
python build_cve_index.py
```


## Usage

### Basic Commands

```bash
# Generate SBOM (Syft CLI must be installed)
python -m src.cli generate-sbom <target_path> -o sbom.json

# Analyze SBOM for vulnerabilities
python -m src.cli analyze sbom.json -ot analysis.json

# Generate vulnerability summary (CAPEC-centric summary)
python -m src.cli vulnerability-summary analysis.json -o summary.json

# Calculate attack surface scores
python -m src.cli calculate-score analysis.json -o score.json

```

### Configuration

The tool uses `config.json` for configuration:

```json
{
  "data_directory": "data",
  "cve_index_file": "data/cve_index.json",
  "capec_file": "data/capec_list.xml",
  "output_directory": "output",
  "log_level": "INFO",
  "scoring": {
    "cve_weight": 0.4,
    "cwe_weight": 0.3,
    "capec_weight": 0.3,
    "saturation_k": 0.6
  }
}
```

## Project Structure

```
AttackSurface/
├── src/                    # Source code
│   ├── cli.py             # Command-line interface
│   ├── analyzers.py       # CVE/CWE/CAPEC analyzers
│   ├── attack_surface_calculator.py  # Risk scoring
│   ├── path_manager.py    # Cross-platform path management
│   └── utils.py           # Utility functions
├── data/                  # Vulnerability databases
│   ├── cve_index.json    # CVE index for fast lookups
│   ├── cves/             # Individual CVE files
│   ├── cwe_list.xml      # CWE database
│   └── capec_list.xml    # CAPEC database
├── output/               # Analysis results
├── config.json          # Configuration file
├── requirements.txt     # Python dependencies
```

## 🔧 Prerequisites

- **SBOM Generation Tools**:
  - [Syft](https://github.com/anchore/syft)


### Output Formats

- **Analysis Results**: Detailed JSON with CVE/CWE/CAPEC findings
- **Risk Scores**: Component-level and overall risk assessments
- **Summary Reports**: High-level statistics and attack patterns

