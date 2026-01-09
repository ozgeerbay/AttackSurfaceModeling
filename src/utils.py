"""
Consolidated utilities for data parsing and SBOM operations.
"""

import json
import subprocess
import xml.etree.ElementTree as ET
from typing import Dict, List, Any, Optional
import os
from pathlib import Path

# Data Parser Class
class DataParser:
    """Parser for CVE, CWE, and CAPEC data files."""
    
    def __init__(self, data_dir: str = "data"):
        self.data_dir = Path(data_dir)
        self.cves_dir = self.data_dir / "cves"
        self.cwe_file = self.data_dir / "cwe_list.xml"
        self.capec_file = self.data_dir / "capec_list.xml"
        
        # Caches for performance
        self._cve_cache = {}
        self._cwe_cache = {}
        self._capec_cache = {}
        self._search_cache = {}
    
    def search_cves(self, search_term: str, limit: int = 20) -> List[Dict[str, Any]]:
        """Search for CVEs in local data files."""
        cache_key = f"{search_term}_{limit}"
        if cache_key in self._search_cache:
            return self._search_cache[cache_key]
        
        results = []
        
        # Automatically detect and search through all available years (most recent first for efficiency)
        years_to_search = []
        if self.cves_dir.exists():
            for year_dir in self.cves_dir.iterdir():
                if year_dir.is_dir() and year_dir.name.isdigit():
                    years_to_search.append(year_dir.name)
            # Sort years in descending order (most recent first)
            years_to_search.sort(reverse=True)
        
        for year in years_to_search:
            year_dir = self.cves_dir / year
            
            for subdir in year_dir.iterdir():
                if not subdir.is_dir():
                    continue
                
                for cve_file in subdir.glob("*.json"):
                    if len(results) >= limit:
                        break
                    
                    try:
                        with open(cve_file, 'r', encoding='utf-8') as f:
                            cve_data = json.load(f)
                        
                        # Check if CVE matches search term
                        if self._cve_matches_search(cve_data, search_term):
                            parsed_cve = self._parse_cve_data(cve_data)
                            results.append(parsed_cve)
                    
                    except Exception as e:
                        print(f"Error parsing {cve_file}: {str(e)}")
                        continue
                
                if len(results) >= limit:
                    break
            
            if len(results) >= limit:
                break
        
        # Cache the results to avoid duplicate searches
        self._search_cache[cache_key] = results
        return results
    
    def get_cve_by_id(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Get a specific CVE by ID."""
        # Check cache first
        if cve_id in self._cve_cache:
            return self._cve_cache[cve_id]
        
        # Search for the CVE file
        year = cve_id.split('-')[1]  # Extract year from CVE-YYYY-XXXX
        cve_number = cve_id.split('-')[2]  # Extract number
        
        # Calculate subdirectory (e.g., CVE-2025-8547 -> 8xxx)
        # Take the first digit and add "xxx"
        first_digit = cve_number[0]
        subdir = f"{first_digit}xxx"
        
        cve_file = self.cves_dir / year / subdir / f"{cve_id}.json"
        
        if cve_file.exists():
            try:
                with open(cve_file, 'r', encoding='utf-8') as f:
                    cve_data = json.load(f)
                
                parsed_cve = self._parse_cve_data(cve_data)
                self._cve_cache[cve_id] = parsed_cve
                return parsed_cve
                
            except Exception as e:
                print(f"Error parsing {cve_file}: {str(e)}")
        
        return None
    
    def get_cwe_by_id(self, cwe_id: str) -> Optional[Dict[str, Any]]:
        """Get a specific CWE by ID from XML."""
        # Check cache first
        if cwe_id in self._cwe_cache:
            return self._cwe_cache[cwe_id]
        
        if not self.cwe_file.exists():
            return None
        
        try:
            tree = ET.parse(self.cwe_file)
            root = tree.getroot()
            
            # Define namespace for the default namespace
            ns = {'cwe': 'http://cwe.mitre.org/cwe-7'}
            
            # Find the specific CWE (using namespace)
            for weakness in root.findall('.//cwe:Weakness', ns):
                if weakness.get('ID') == cwe_id:
                    cwe_data = self._parse_cwe_element(weakness, ns)
                    self._cwe_cache[cwe_id] = cwe_data
                    return cwe_data
                    
        except Exception as e:
            print(f"Error parsing CWE XML: {str(e)}")
        
        return None
    
    def get_capec_by_id(self, capec_id: str) -> Optional[Dict[str, Any]]:
        """Get a specific CAPEC by ID from XML."""
        # Check cache first
        if capec_id in self._capec_cache:
            return self._capec_cache[capec_id]
        
        if not self.capec_file.exists():
            return None
        
        try:
            tree = ET.parse(self.capec_file)
            root = tree.getroot()
            
            # Find the specific CAPEC (using namespace for this format)
            ns = {'capec': 'http://capec.mitre.org/capec-3'}
            
            # Extract numeric ID from CAPEC ID (e.g., "CAPEC-118" -> "118")
            numeric_id = capec_id.replace('CAPEC-', '') if capec_id.startswith('CAPEC-') else capec_id
            
            # Find the specific CAPEC
            attack_patterns = root.findall('.//capec:Attack_Pattern', ns)
            
            for attack_pattern in attack_patterns:
                pattern_id = attack_pattern.get('ID')
                if pattern_id == numeric_id:
                    capec_data = self._parse_capec_element(attack_pattern, ns)
                    self._capec_cache[capec_id] = capec_data
                    return capec_data
                    
        except Exception as e:
            print(f"Error parsing CAPEC XML: {str(e)}")
        
        return None
    
    def _cve_matches_search(self, cve_data: Dict[str, Any], search_term: str) -> bool:
        """Check if CVE matches search term."""
        # Handle CVE 5.1 format
        if 'containers' in cve_data:
            cna = cve_data['containers'].get('cna', {})
            
            # Search in descriptions
            descriptions = cna.get('descriptions', [])
            for desc in descriptions:
                if search_term.lower() in desc.get('value', '').lower():
                    return True
            
            # Search in affected products
            affected = cna.get('affected', [])
            for entry in affected:
                product = entry.get('product', '').lower()
                vendor = entry.get('vendor', '').lower()
                if search_term.lower() in product or search_term.lower() in vendor:
                    return True
        
        # Handle legacy format
        elif 'CVE_data_meta' in cve_data:
            # Search in description
            description = cve_data.get('description', {}).get('description_data', [])
            for desc in description:
                if search_term.lower() in desc.get('value', '').lower():
                    return True
        
        return False
    
    def _parse_cve_data(self, cve_data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse CVE data into a standardized format."""
        parsed = {
            'id': '',
            'description': '',
            'severity': 'Unknown',
            'published_date': '',
            'last_modified_date': '',
            'references': [],
            'cwe_ids': [],
            'cvss_score': 'Unknown',
            'year': '',
            'affected_products': []
        }
        
        # Handle CVE 5.1 format
        if 'containers' in cve_data:
            cna = cve_data['containers'].get('cna', {})
            
            # Extract CVE ID
            parsed['id'] = cve_data.get('cveMetadata', {}).get('cveId', '')
            
            # Extract description
            descriptions = cna.get('descriptions', [])
            for desc in descriptions:
                if desc.get('lang') == 'en':
                    parsed['description'] = desc.get('value', '')
                    break
            
            # Extract affected products
            affected = cna.get('affected', [])
            for entry in affected:
                product = entry.get('product', '')
                vendor = entry.get('vendor', '')
                if product:
                    parsed['affected_products'].append(f"{vendor} {product}".strip())
            
            # Extract references
            references = cna.get('references', [])
            parsed['references'] = [ref.get('url', '') for ref in references]
            
            # Extract CWEs from problemTypes
            problem_types = cna.get('problemTypes', [])
            for problem_type in problem_types:
                descriptions = problem_type.get('descriptions', [])
                for desc in descriptions:
                    cwe_id = desc.get('cweId', '')
                    if cwe_id and cwe_id.startswith('CWE-'):
                        parsed['cwe_ids'].append(cwe_id)
            
            # Extract CVSS score
            metrics = cna.get('metrics', [])
            for metric in metrics:
                if 'cvssV3_1' in metric:
                    cvss = metric['cvssV3_1']
                    parsed['cvss_score'] = str(cvss.get('baseScore', 'Unknown'))
                    parsed['severity'] = cvss.get('baseSeverity', 'Unknown')
                    break
        
        # Handle legacy format
        elif 'CVE_data_meta' in cve_data:
            meta = cve_data['CVE_data_meta']
            parsed['id'] = meta.get('ID', '')
            
            # Extract description
            description = cve_data.get('description', {})
            desc_data = description.get('description_data', [])
            for desc in desc_data:
                if desc.get('lang') == 'en':
                    parsed['description'] = desc.get('value', '')
                    break
            
            # Extract references
            references = cve_data.get('references', {}).get('reference_data', [])
            parsed['references'] = [ref.get('url', '') for ref in references]
        
        # Extract year from CVE ID
        if parsed['id']:
            try:
                parsed['year'] = parsed['id'].split('-')[1]
            except:
                pass
        
        return parsed
    
    def _parse_cwe_element(self, weakness_elem, ns: Dict[str, str]) -> Dict[str, Any]:
        """Parse a CWE XML element."""
        cwe_data = {
            'id': weakness_elem.get('ID', ''),
            'name': '',
            'description': '',
            'abstraction': weakness_elem.get('Abstraction', 'Unknown'),
            'status': weakness_elem.get('Status', 'Unknown'),
            'likelihood': 'Unknown',
            'impact': 'Unknown'
        }
        
        # Extract name
        name_elem = weakness_elem.find('.//cwe:Name', ns)
        if name_elem is not None:
            cwe_data['name'] = name_elem.text or ''
        
        # Extract description
        desc_elem = weakness_elem.find('.//cwe:Description', ns)
        if desc_elem is not None:
            cwe_data['description'] = desc_elem.text or ''
        
        return cwe_data
    
    def _parse_capec_element(self, attack_pattern_elem, ns: Dict[str, str]) -> Dict[str, Any]:
        """Parse a CAPEC XML element."""
        capec_data = {
            'id': attack_pattern_elem.get('ID', ''),
            'name': '',
            'description': '',
            'pattern_abstraction': attack_pattern_elem.get('Abstraction', 'Unknown'),
            'status': attack_pattern_elem.get('Status', 'Unknown'),
            'likelihood_of_attack': 'Unknown',
            'severity': 'Unknown',
            'relationships': [],
            'references': [],
            'prerequisites': [],
            'solutions': [],
            'attack_execution_flow': [],
            'attack_prerequisites': [],
            'attack_skills': [],
            'attack_resources': []
        }
        
        # Extract name (it's an attribute, not a child element)
        capec_data['name'] = attack_pattern_elem.get('Name', '')
        
        # Extract description
        desc_elem = attack_pattern_elem.find('.//capec:Description', ns)
        if desc_elem is not None:
            capec_data['description'] = desc_elem.text or ''
        
        # Extract likelihood of attack
        likelihood_elem = attack_pattern_elem.find('.//capec:Likelihood_Of_Attack', ns)
        if likelihood_elem is not None:
            capec_data['likelihood_of_attack'] = likelihood_elem.text or 'Unknown'
        
        # Extract typical severity
        severity_elem = attack_pattern_elem.find('.//capec:Typical_Severity', ns)
        if severity_elem is not None:
            capec_data['severity'] = severity_elem.text or 'Unknown'
        
        # Extract related attack patterns (relationships)
        related_patterns = attack_pattern_elem.findall('.//capec:Related_Attack_Pattern', ns)
        for pattern in related_patterns:
            nature = pattern.get('Nature', 'Unknown')
            capec_id = pattern.get('CAPEC_ID', '')
            if capec_id:
                capec_data['relationships'].append({
                    'nature': nature,
                    'capec_id': f"CAPEC-{capec_id}"
                })
        
        # Extract execution flow
        execution_flow = attack_pattern_elem.find('.//capec:Execution_Flow', ns)
        if execution_flow is not None:
            attack_steps = execution_flow.findall('.//capec:Attack_Step', ns)
            for step in attack_steps:
                step_num = step.find('.//capec:Step', ns)
                phase = step.find('.//capec:Phase', ns)
                step_desc = step.find('.//capec:Description', ns)
                
                if step_num is not None and phase is not None and step_desc is not None:
                    capec_data['attack_execution_flow'].append({
                        'step': step_num.text or '',
                        'phase': phase.text or '',
                        'description': step_desc.text or ''
                    })
        
        # Extract prerequisites
        prerequisites = attack_pattern_elem.findall('.//capec:Prerequisite', ns)
        for prereq in prerequisites:
            if prereq.text:
                capec_data['prerequisites'].append(prereq.text.strip())
        
        # Extract solutions
        solutions = attack_pattern_elem.findall('.//capec:Solution', ns)
        for solution in solutions:
            if solution.text:
                capec_data['solutions'].append(solution.text.strip())
        
        # Extract references
        references = attack_pattern_elem.findall('.//capec:Reference', ns)
        for ref in references:
            ref_id = ref.get('Reference_ID', '')
            if ref_id:
                capec_data['references'].append(ref_id)
        
        return capec_data
    
    def get_stats(self) -> Dict[str, Any]:
        """Get statistics about the data files."""
        stats = {
            'cve_files': 0,
            'cwe_entries': 0,
            'capec_entries': 0
        }
        
        # Count CVE files
        if self.cves_dir.exists():
            for year_dir in self.cves_dir.iterdir():
                if year_dir.is_dir() and year_dir.name.isdigit():
                    for subdir in year_dir.iterdir():
                        if subdir.is_dir():
                            stats['cve_files'] += len(list(subdir.glob("*.json")))
        
        # Count CWE entries
        if self.cwe_file.exists():
            try:
                tree = ET.parse(self.cwe_file)
                root = tree.getroot()
                ns = {'cwe': 'http://cwe.mitre.org/cwe-7'}
                stats['cwe_entries'] = len(root.findall('.//cwe:Weakness', ns))
            except:
                pass
        
        # Count CAPEC entries
        if self.capec_file.exists():
            try:
                tree = ET.parse(self.capec_file)
                root = tree.getroot()
                ns = {'capec': 'http://capec.mitre.org/capec-3'}
                stats['capec_entries'] = len(root.findall('.//capec:Attack_Pattern', ns))
            except:
                pass
        
        return stats
    
    def clear_search_cache(self):
        """Clear the search cache."""
        self._search_cache.clear()
    
    def get_cache_stats(self) -> Dict[str, int]:
        """Get cache statistics."""
        return {
            'cve_cache': len(self._cve_cache),
            'cwe_cache': len(self._cwe_cache),
            'capec_cache': len(self._capec_cache),
            'search_cache': len(self._search_cache)
        }

# Global data parser instance
data_parser = DataParser()

# SBOM Utilities Class
class SBOMUtils:
    """Utilities for handling SBOM operations."""
    
    @staticmethod
    def generate_sbom(target_path: str, output_file: str = None) -> str:
        """
        Generate a Software Bill of Materials (SBOM) using Syft.
        
        Args:
            target_path: Path to the target directory or file
            output_file: Optional output file path
            
        Returns:
            Path to the generated SBOM file
        """
        if output_file is None:
            output_file = "sbom.json"
        
        try:
            # Run Syft to generate SBOM
            # Capture as bytes and decode explicitly as UTF-8 to avoid Windows cp1252 issues
            result = subprocess.run([
                'syft',
                target_path,
                '-o', 'cyclonedx-json',
                '-q'
            ], check=True, capture_output=True)

            stdout_text = (result.stdout or b'').decode('utf-8', errors='replace')
            
            # Check if syft found any components
            if not stdout_text.strip():
                # Create an empty SBOM if no components found
                sbom_data = {
                    'metadata': {
                        'timestamp': '',
                        'tools': [{'name': 'syft', 'version': '1.26.1'}],
                        'component': {}
                    },
                    'components': []
                }
            else:
                # Parse the captured output directly
                sbom_data = json.loads(stdout_text)
            
            # Process components (defensive against missing/null fields)
            components = []
            for component in sbom_data.get('components', []) or []:
                props = {}
                for prop in (component.get('properties') or []):
                    name = prop.get('name')
                    value = prop.get('value')
                    if name is not None:
                        props[name] = value

                licenses = []
                for lic in (component.get('licenses') or []):
                    name = lic.get('name')
                    if name:
                        licenses.append(name)

                processed_component = {
                    'name': component.get('name') or '',
                    'version': component.get('version') or '',
                    'type': component.get('type') or '',
                    'purl': component.get('purl') or '',
                    'metadata': {
                        'description': component.get('description') or '',
                        'licenses': licenses,
                        'properties': props
                    }
                }
                components.append(processed_component)
            
            # Save processed SBOM
            processed_sbom = {
                'metadata': {
                    'timestamp': sbom_data.get('metadata', {}).get('timestamp', ''),
                    'tools': sbom_data.get('metadata', {}).get('tools', []),
                    'component': sbom_data.get('metadata', {}).get('component', {})
                },
                'components': components
            }
            
            with open(output_file, 'w') as f:
                json.dump(processed_sbom, f, indent=2)
            
            return output_file
            
        except subprocess.CalledProcessError as e:
            stderr_msg = e.stderr.decode() if hasattr(e.stderr, 'decode') else str(e.stderr)
            print(f"Error generating SBOM: {stderr_msg}")
            raise
        except Exception as e:
            print(f"Error processing SBOM: {str(e)}")
            raise
    
    @staticmethod
    def load_sbom(sbom_file: str) -> Dict[str, Any]:
        """
        Load and validate a SBOM file.
        
        Args:
            sbom_file: Path to the SBOM file
            
        Returns:
            Dictionary containing SBOM data
        """
        try:
            # Read as bytes first to detect BOM/encoding variations produced by shells
            with open(sbom_file, 'rb') as bf:
                raw = bf.read()

            # Detect BOM/encoding
            if raw.startswith(b'\xef\xbb\xbf'):
                text = raw.decode('utf-8-sig', errors='strict')
            elif raw.startswith(b'\xff\xfe') or raw.startswith(b'\xfe\xff'):
                # UTF-16 LE/BE
                try:
                    text = raw.decode('utf-16', errors='strict')
                except UnicodeDecodeError:
                    # Fallback to LE explicitly
                    text = raw.decode('utf-16-le', errors='strict')
            else:
                # Try UTF-8 first, then fall back to UTF-16 if needed
                try:
                    text = raw.decode('utf-8', errors='strict')
                except UnicodeDecodeError:
                    text = raw.decode('utf-16', errors='strict')

            sbom_data = json.loads(text)
            
            # Validate required fields
            if 'components' not in sbom_data:
                raise ValueError("SBOM file missing 'components' field")
            
            return sbom_data
            
        except FileNotFoundError:
            raise FileNotFoundError(f"SBOM file not found: {sbom_file}")
        except json.JSONDecodeError:
            raise ValueError(f"Invalid JSON in SBOM file: {sbom_file}")
        except Exception as e:
            raise Exception(f"Error loading SBOM: {str(e)}")
    
    @staticmethod
    def filter_components(sbom_data: Dict[str, Any], 
                         component_type: Optional[str] = None,
                         min_severity: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Filter components from SBOM data.
        
        Args:
            sbom_data: Dictionary containing SBOM data
            component_type: Optional component type to filter by
            min_severity: Optional minimum severity level to filter by
            
        Returns:
            List of filtered components
        """
        components = sbom_data.get('components', [])
        
        if component_type:
            components = [
                comp for comp in components
                if comp.get('type') == component_type
            ]
        
        if min_severity:
            severity_levels = {
                'Critical': 4,
                'High': 3,
                'Medium': 2,
                'Low': 1,
                'Minimal': 0
            }
            min_level = severity_levels.get(min_severity, 0)
            
            components = [
                comp for comp in components
                if severity_levels.get(comp.get('risk', {}).get('risk_level', 'Minimal'), 0) >= min_level
            ]
        
        return components

# Global SBOM utilities instance
sbom_utils = SBOMUtils()
