"""
Consolidated analyzers for CVE, CWE, and CAPEC analysis.
"""

from typing import Dict, List, Any, Optional
import json
import os
from abc import ABC, abstractmethod
from .utils import data_parser
from .core import version_utils, config
from .path_manager import path_manager

# Base Analyzer Class
class BaseAnalyzer(ABC):
    """Base class for all analyzers."""
    
    def __init__(self):
        self.processed_items = set()
    
    @abstractmethod
    def analyze(self, component: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze a component and return findings."""
        pass
    
    def _format_finding(self, vulnerability_id: str, description: str, 
                        severity: str, details: Dict[str, Any]) -> Dict[str, Any]:
        """Format a finding consistently across analyzers."""
        return {
            'vulnerability_id': vulnerability_id,
            'description': description,
            'severity': severity,
            'details': details,
            'timestamp': '2025-08-08'
        }

# CVE Analyzer
class CVEAnalyzer(BaseAnalyzer):
    """Analyzer for CVE vulnerabilities using the CVE index."""
    
    def __init__(self):
        super().__init__()
        self.processed_cves = set()  # Track processed CVEs to avoid duplicates
        self.cve_index = self._load_cve_index()
        self.cve_data_cache = {}  # Cache full CVE data in memory
    
    def _load_cve_index(self) -> Dict[str, List[str]]:
        """Load the CVE index for fast lookups."""
        index_path = path_manager.get_cve_index_path()
        if index_path.exists():
            try:
                with open(index_path, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception as e:
                print(f"Warning: Could not load CVE index: {e}")
                return {}
        else:
            print("Warning: CVE index not found. Using direct search.")
            return {}
    
    def _load_cve_data_batch(self, cve_ids: List[str]) -> Dict[str, Dict[str, Any]]:
        """Load multiple CVE data files in batch for efficiency."""
        batch_data = {}
        
        for cve_id in cve_ids:
            if cve_id in self.cve_data_cache:
                batch_data[cve_id] = self.cve_data_cache[cve_id]
                continue
                
            # Get CVE data using data parser
            cve_data = data_parser.get_cve_by_id(cve_id)
            if cve_data:
                batch_data[cve_id] = cve_data
                self.cve_data_cache[cve_id] = cve_data
        
        return batch_data
    
    def clear_processed_cache(self):
        """Clear the processed CVEs cache to free memory."""
        self.processed_cves.clear()
        self.cve_data_cache.clear()
    
    def analyze(self, component: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze a component for CVE vulnerabilities using CVE index."""
        if not self._should_analyze_component(component):
            return []
        
        # Get component details
        name = component.get('name', '').lower()
        version = component.get('version', '')
        vendor = component.get('vendor', '').lower()
        
        # Use CVE index for fast lookups
        findings = []
        
        if self.cve_index:
            # Use CVE index for fast lookups with more specific search
            findings.extend(self._search_cves_using_index(name, version))
            
            # Only search vendor+name if vendor is meaningful and different
            if vendor and vendor.lower() != name.lower() and len(vendor) > 2:
                vendor_name_search = f"{vendor} {name}"
                findings.extend(self._search_cves_using_index(vendor_name_search, version))
        else:
            # Fallback to direct search if index not available
            findings.extend(self._search_cves_direct(name, version))
            
            if vendor and vendor.lower() != name.lower() and len(vendor) > 2:
                vendor_name_search = f"{vendor} {name}"
                findings.extend(self._search_cves_direct(vendor_name_search, version))
        
        return findings
    
    def _search_cves_using_index(self, search_term: str, component_version: str) -> List[Dict[str, Any]]:
        """Search for CVEs using the CVE index for fast lookups."""
        findings = []
        
        try:
            # Search the CVE index
            matching_cve_ids = []
            
            # More specific search to avoid false positives
            search_term_lower = search_term.lower()
            
            for product_name, cve_ids in self.cve_index.items():
                product_lower = product_name.lower()
                
                # Only match if the search term is a significant part of the product name
                # Avoid matching generic terms like "zoom" to unrelated products
                if (search_term_lower in product_lower and 
                    len(search_term_lower) >= 3 and  # Avoid very short matches
                    (search_term_lower == product_lower or  # Exact match
                     product_lower.startswith(search_term_lower + " ") or  # Starts with search term
                     product_lower.endswith(" " + search_term_lower) or  # Ends with search term
                     " " + search_term_lower + " " in product_lower or  # Contains as word
                     (search_term_lower == 'zoom' and 'zoom' in product_lower))):  # Special case for Zoom
                    
                    # Additional filtering: check if the CVE description actually mentions the component
                    # This prevents false positives like IBM CVE for Zoom components
                    # Also check if product name contains common false positive indicators
                    if not any(fp in product_lower for fp in ['baby', 'monitor', 'wifi', 'summer']):
                        # For Zoom components, allow more specific matches like "zoom client for meetings"
                        if search_term_lower == 'zoom' and 'zoom' in product_lower:
                            # Allow Zoom-related products but filter out false positives
                            if not any(fp in product_lower for fp in ['baby', 'monitor', 'wifi', 'summer', 'zoomsounds', 'zoomit']):
                                matching_cve_ids.extend(cve_ids)
                        else:
                            matching_cve_ids.extend(cve_ids)
            
            # Remove duplicates
            matching_cve_ids = list(set(matching_cve_ids))
            
            if not matching_cve_ids:
                return findings
            
            # Load CVE data in batch for efficiency
            cve_data_batch = self._load_cve_data_batch(matching_cve_ids[:10])  # Limit to first 10
            
            # Process each CVE
            for cve_id, cve_data in cve_data_batch.items():
                if cve_id in self.processed_cves:
                    continue
                
                # Check if version is affected
                if not self._is_version_affected_local(cve_data, component_version):
                    continue
                
                # Additional validation: check if CVE description actually mentions the component
                description = cve_data.get('description', '').lower()
                if search_term_lower not in description:
                    # Skip if component name is not mentioned in CVE description
                    continue
                
                # Extract CVE details
                severity = cve_data.get('severity', 'Unknown')
                details = self._get_details_local(cve_data)
                
                # Add finding
                finding = self._format_finding(
                    vulnerability_id=cve_id,
                    description=cve_data.get('description', ''),  # Use original description
                    severity=severity,
                    details=details
                )
                findings.append(finding)
                self.processed_cves.add(cve_id)
                
        except Exception as e:
            # Silently continue if CVE index search fails
            pass
        
        return findings
    
    def _search_cves_direct(self, search_term: str, component_version: str) -> List[Dict[str, Any]]:
        """Search for CVEs using direct file search (fallback method)."""
        findings = []
        
        try:
            # Search local data files
            cves = data_parser.search_cves(search_term, limit=20)
            
            # Process each CVE
            for cve in cves:
                cve_id = cve.get('id')
                
                # Skip if already processed
                if cve_id in self.processed_cves:
                    continue
                
                # Check if version is affected
                if not self._is_version_affected_local(cve, component_version):
                    continue
                
                # Extract CVE details
                description = cve.get('description', '')
                severity = cve.get('severity', 'Unknown')
                details = self._get_details_local(cve)
                
                # Add finding
                finding = self._format_finding(
                    vulnerability_id=cve_id,
                    description=description,
                    severity=severity,
                    details=details
                )
                findings.append(finding)
                self.processed_cves.add(cve_id)
                
        except Exception as e:
            # Silently continue if direct search fails
            pass
        
        return findings
    
    def _should_analyze_component(self, component: Dict[str, Any]) -> bool:
        """Check if a component should be analyzed."""
        name = component.get('name', '').lower()
        return name not in config.skip_components
    
    def _is_version_affected_local(self, cve: Dict[str, Any], component_version: str) -> bool:
        """Check if the component version is affected by the CVE using local data format."""
        if not component_version:
            return True  # If no version info, assume affected
        
        # Check if CVE has version information
        if 'containers' in cve:
            cna = cve.get('containers', {}).get('cna', {})
            affected = cna.get('affected', [])
            
            for entry in affected:
                versions = entry.get('versions', [])
                if not versions:
                    # If no specific version info, assume affected
                    return True
                
                # Check if our version is in the affected versions
                for version_info in versions:
                    version_status = version_info.get('status', 'unknown')
                    version_number = version_info.get('version', '')
                    
                    # If version is marked as unaffected, check if it matches our version
                    if version_status == 'unaffected' and version_number:
                        # Simple version comparison - if our version is >= unaffected version, we're safe
                        try:
                            from packaging import version as pkg_version
                            our_ver = pkg_version.parse(component_version)
                            unaffected_ver = pkg_version.parse(version_number)
                            if our_ver >= unaffected_ver:
                                return False  # Our version is not affected
                        except:
                            # If version parsing fails, do simple string comparison
                            if component_version >= version_number:
                                return False
        
        # If no version info or can't determine, assume affected
        return True
    
    def _get_details_local(self, cve: Dict[str, Any]) -> Dict[str, Any]:
        """Extract additional details from CVE in local data format."""
        return {
            'published': cve.get('published_date'),
            'last_modified': cve.get('last_modified_date'),
            'references': cve.get('references', []),
            'cwe_ids': cve.get('cwe_ids', []),
            'cvss_score': cve.get('cvss_score'),
            'year': cve.get('year')
        }

# CWE Analyzer
class CWEAnalyzer(BaseAnalyzer):
    """Analyzer for CWE weaknesses using the MITRE database."""
    
    def __init__(self):
        super().__init__()
        self.processed_cwes = set()  # Track processed CWEs to avoid duplicates
    
    def analyze(self, component: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze a component for CWE weaknesses."""
        findings = []
        
        # Extract CWE IDs from component metadata
        cwe_ids = self._extract_cwe_ids(component)
        
        # Analyze each CWE
        for cwe_id in cwe_ids:
            if cwe_id in self.processed_cwes:
                continue
                
            try:
                # Get CWE data from local XML file
                cwe_data = data_parser.get_cwe_by_id(cwe_id)
                
                if not cwe_data:
                    continue
                
                # Extract CWE details
                description = self._get_description(cwe_data)
                severity = self._get_severity(cwe_data)
                details = self._get_details(cwe_data)
                
                # Add finding
                finding = self._format_finding(
                    vulnerability_id=cwe_id,
                    description=description,
                    severity=severity,
                    details=details
                )
                findings.append(finding)
                self.processed_cwes.add(cwe_id)
                
            except Exception as e:
                # Silently continue if CWE analysis fails
                pass
        
        return findings
    
    def _extract_cwe_ids(self, component: Dict[str, Any]) -> List[str]:
        """Extract CWE IDs from component metadata."""
        cwe_ids = []
        
        # Check for CWE IDs in component metadata
        if 'metadata' in component:
            metadata = component['metadata']
            if 'cwe' in metadata:
                cwe_ids.extend(metadata['cwe'])
        
        # Check for CWE IDs in vulnerability findings
        if 'vulnerabilities' in component:
            for vuln in component['vulnerabilities']:
                if 'cwe' in vuln:
                    cwe_ids.extend(vuln['cwe'])
        
        # Clean and validate CWE IDs
        cleaned_cwe_ids = [cwe_id.strip() for cwe_id in cwe_ids if cwe_id.strip()]
        return cleaned_cwe_ids
    
    def _get_description(self, cwe_data: Dict[str, Any]) -> str:
        """Extract description from CWE data."""
        return cwe_data.get('description', '')
    
    def _get_severity(self, cwe_data: Dict[str, Any]) -> str:
        """Extract severity from CWE data."""
        # CWE doesn't have direct severity, use likelihood and impact
        likelihood = cwe_data.get('likelihood', 'Unknown')
        impact = cwe_data.get('impact', 'Unknown')
        return f"Likelihood: {likelihood}, Impact: {impact}"
    
    def _get_details(self, cwe_data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract additional details from CWE data."""
        return {
            'name': cwe_data.get('name'),
            'abstraction': cwe_data.get('abstraction'),
            'status': cwe_data.get('status'),
            'relationships': cwe_data.get('relationships', []),
            'references': cwe_data.get('references', []),
            'modes_of_introduction': cwe_data.get('modes_of_introduction', []),
            'common_consequences': cwe_data.get('common_consequences', [])
        }

# CAPEC Analyzer
class CAPECAnalyzer(BaseAnalyzer):
    """Analyzer for CAPEC attack patterns using the MITRE database."""
    
    def __init__(self):
        super().__init__()
        self.processed_capecs = set()  # Track processed CAPECs to avoid duplicates
    
    def analyze(self, component: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze a component for CAPEC attack patterns."""
        findings = []
        
        # Extract CAPEC IDs from component metadata
        capec_ids = self._extract_capec_ids(component)
        
        # Analyze each CAPEC
        for capec_id in capec_ids:
            if capec_id in self.processed_capecs:
                continue
                
            try:
                # Get CAPEC data from local XML file
                capec_data = data_parser.get_capec_by_id(capec_id)
                
                if not capec_data:
                    continue
                
                # Extract CAPEC details
                description = self._get_description(capec_data)
                severity = self._get_severity(capec_data)
                details = self._get_details(capec_data)
                
                # Add finding
                finding = self._format_finding(
                    vulnerability_id=capec_id,
                    description=description,
                    severity=severity,
                    details=details
                )
                findings.append(finding)
                self.processed_capecs.add(capec_id)
                
            except Exception as e:
                print(f"Error analyzing CAPEC {capec_id}: {str(e)}")
        
        return findings
    
    def _extract_capec_ids(self, component: Dict[str, Any]) -> List[str]:
        """Extract CAPEC IDs from component metadata."""
        capec_ids = []
        
        # Check for CAPEC IDs in component metadata
        if 'metadata' in component:
            metadata = component['metadata']
            if 'capec' in metadata:
                capec_ids.extend(metadata['capec'])
        
        # Check for CAPEC IDs in vulnerability findings
        if 'vulnerabilities' in component:
            for vuln in component['vulnerabilities']:
                if 'capec' in vuln:
                    capec_ids.extend(vuln['capec'])
        
        # Clean and validate CAPEC IDs
        cleaned_capec_ids = [capec_id.strip() for capec_id in capec_ids if capec_id.strip()]
        return cleaned_capec_ids
    
    def _get_description(self, capec_data: Dict[str, Any]) -> str:
        """Extract description from CAPEC data."""
        return capec_data.get('description', '')
    
    def _get_severity(self, capec_data: Dict[str, Any]) -> str:
        """Extract severity from CAPEC data."""
        # CAPEC uses likelihood of attack and severity of technical impact
        likelihood = capec_data.get('likelihood_of_attack', 'Unknown')
        severity = capec_data.get('severity', 'Unknown')
        return f"Likelihood: {likelihood}, Severity: {severity}"
    
    def _get_details(self, capec_data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract additional details from CAPEC data."""
        return {
            'name': capec_data.get('name'),
            'pattern_abstraction': capec_data.get('pattern_abstraction'),
            'status': capec_data.get('status'),
            'relationships': capec_data.get('relationships', []),
            'references': capec_data.get('references', []),
            'prerequisites': capec_data.get('prerequisites', []),
            'solutions': capec_data.get('solutions', []),
            'attack_execution_flow': capec_data.get('attack_execution_flow', []),
            'attack_prerequisites': capec_data.get('attack_prerequisites', []),
            'attack_skills': capec_data.get('attack_skills', []),
            'attack_resources': capec_data.get('attack_resources', [])
        }

# CVE-CWE Linker
class CVECWELinker(BaseAnalyzer):
    """Links CVEs to their corresponding CWEs by extracting CWE IDs from CVE data."""
    
    def __init__(self):
        super().__init__()
        self.processed_cves = set()  # Track processed CVEs to avoid duplicates
    
    def analyze(self, component: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze a component for CWE weaknesses (required by BaseAnalyzer)."""
        # This method is required by BaseAnalyzer but not used for CVE-CWE linking
        return []
    
    def link_cves_to_cwes(self, cve_findings: List[Dict[str, Any]]) -> List[str]:
        """Extract CWE IDs from CVE findings."""
        cwe_ids = set()
        
        for finding in cve_findings:
            cve_id = finding.get('vulnerability_id')
            
            # Skip if already processed
            if cve_id in self.processed_cves:
                continue
            
            try:
                # Get detailed CVE data to extract CWE IDs
                cve_data = data_parser.get_cve_by_id(cve_id)
                
                if cve_data and cve_data.get('cwe_ids'):
                    # Extract CWE IDs from the CVE
                    for cwe_id in cve_data['cwe_ids']:
                        # Clean up CWE ID format (remove 'CWE-' prefix if present)
                        clean_cwe_id = cwe_id.replace('CWE-', '') if cwe_id.startswith('CWE-') else cwe_id
                        cwe_ids.add(clean_cwe_id)
                
                self.processed_cves.add(cve_id)
                
            except Exception as e:
                print(f"Error extracting CWEs from {cve_id}: {str(e)}")
                continue
        
        return sorted(list(cwe_ids))
    
    def link_cwes_to_capecs(self, cwe_findings: List[Dict[str, Any]]) -> List[str]:
        """Link CWE findings to relevant CAPEC attack patterns."""
        capec_ids = set()
        
        for finding in cwe_findings:
            cwe_id = finding.get('vulnerability_id', '')
            
            # Extract CWE number from CWE ID
            if cwe_id.startswith('CWE-'):
                cwe_number = cwe_id.replace('CWE-', '')
            else:
                cwe_number = cwe_id
            
            # Also try to find CAPECs by searching CAPEC XML for CWE references
            try:
                found_capecs = self._find_capecs_by_cwe(cwe_number)
                if found_capecs:
                    capec_ids.update(found_capecs)
            except Exception as e:
                print(f"Error finding CAPECs for {cwe_id}: {str(e)}")
        
        return sorted(list(capec_ids))
    
    def _find_capecs_by_cwe(self, cwe_number: str) -> List[str]:
        """Find CAPEC patterns that reference a specific CWE."""
        capec_ids = []
        
        try:
            # Search for CWE references in CAPEC XML
            import xml.etree.ElementTree as ET
            from pathlib import Path
            
            capec_file = path_manager.get_capec_file_path()
            if not capec_file.exists():
                return capec_ids
            
            tree = ET.parse(capec_file)
            root = tree.getroot()
            
            # Define the namespace
            ns = {'capec': 'http://capec.mitre.org/capec-3'}
            
            # Use the simpler approach: iterate through all Attack_Patterns and check their Related_Weaknesses
            # This is more reliable than trying to navigate up the XML tree
            for attack_pattern in root.findall('.//capec:Attack_Pattern', ns):
                capec_id = attack_pattern.get('ID')
                if not capec_id:
                    continue
                
                # Check if this CAPEC has a Related_Weakness element with our CWE
                for weakness in attack_pattern.findall('.//capec:Related_Weakness', ns):
                    if weakness.get('CWE_ID') == cwe_number:
                        capec_ids.append(f"CAPEC-{capec_id}")
                        break
            
        except Exception as e:
            print(f"Error searching CAPEC XML for CWE-{cwe_number}: {str(e)}")
        
        return capec_ids
    
    def get_cwe_details(self, cwe_ids: List[str]) -> List[Dict[str, Any]]:
        """Get detailed information for a list of CWE IDs."""
        cwe_details = []
        
        for cwe_id in cwe_ids:
            try:
                cwe_data = data_parser.get_cwe_by_id(cwe_id)
                
                if cwe_data:
                    cwe_details.append({
                        'id': f"CWE-{cwe_id}",
                        'name': cwe_data.get('name', 'Unknown'),
                        'description': cwe_data.get('description', ''),
                        'abstraction': cwe_data.get('abstraction', 'Unknown'),
                        'status': cwe_data.get('status', 'Unknown'),
                        'likelihood': cwe_data.get('likelihood', 'Unknown'),
                        'impact': cwe_data.get('impact', 'Unknown')
                    })
                
            except Exception as e:
                print(f"Error getting details for CWE-{cwe_id}: {str(e)}")
                continue
        
        return cwe_details
    
    def analyze_component_cwes(self, component: Dict[str, Any], cve_findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze a component's CVEs and extract their CWEs."""
        findings = []
        
        # Extract CWE IDs from CVEs
        cwe_ids = self.link_cves_to_cwes(cve_findings)
        
        if not cwe_ids:
            return findings
        
        # Get detailed CWE information
        cwe_details = self.get_cwe_details(cwe_ids)
        
        # Format findings
        for cwe_data in cwe_details:
            finding = self._format_finding(
                vulnerability_id=cwe_data['id'],
                description=cwe_data['description'],
                severity=f"Likelihood: {cwe_data['likelihood']}, Impact: {cwe_data['impact']}",
                details={
                    'name': cwe_data['name'],
                    'abstraction': cwe_data['abstraction'],
                    'status': cwe_data['status'],
                    'source_cves': [f.get('vulnerability_id') for f in cve_findings]
                }
            )
            findings.append(finding)
        
        return findings
    
    def clear_processed_cache(self):
        """Clear the processed CVEs cache to free memory."""
        self.processed_cves.clear()
