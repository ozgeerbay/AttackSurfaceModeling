import json
from typing import Dict, List, Any
from datetime import datetime

class ReportGenerator:
    """Generates analysis reports in various formats."""
    
    def __init__(self):
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    def generate_json_report(self, 
                           components: List[Dict[str, Any]], 
                           output_file: str = None) -> str:
        """
        Generate a JSON report of the analysis results.
        
        Args:
            components: List of analyzed components with their findings
            output_file: Optional output file path
            
        Returns:
            Path to the generated report file
        """
        if output_file is None:
            output_file = f"analysis_report_{self.timestamp}.json"
        
        report = {
            'timestamp': self.timestamp,
            'total_components': len(components),
            'components': components,
            'summary': self._generate_summary(components)
        }
        
        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        return output_file
    
    def generate_markdown_report(self, 
                               components: List[Dict[str, Any]], 
                               output_file: str = None) -> str:
        """
        Generate a Markdown report of the analysis results.
        
        Args:
            components: List of analyzed components with their findings
            output_file: Optional output file path
            
        Returns:
            Path to the generated report file
        """
        if output_file is None:
            output_file = f"analysis_report_{self.timestamp}.md"
        
        with open(output_file, 'w') as f:
            # Write header
            f.write("# Vulnerability Analysis Report\n\n")
            f.write(f"Generated on: {self.timestamp}\n\n")
            
            # Write summary
            f.write("## Summary\n\n")
            summary = self._generate_summary(components)
            f.write(f"- Total Components Analyzed: {summary['total_components']}\n")
            f.write(f"- Components with Vulnerabilities: {summary['components_with_vulnerabilities']}\n")
            f.write(f"- Total Vulnerabilities Found: {summary['total_vulnerabilities']}\n")
            f.write(f"- Risk Distribution: {summary['risk_distribution']}\n\n")
            
            # Write component details
            f.write("## Component Details\n\n")
            for component in components:
                f.write(f"### {component['name']} (v{component.get('version', 'N/A')})\n\n")
                
                # Write risk score
                risk = component.get('risk', {})
                f.write(f"**Risk Score:** {risk.get('overall_score', 'N/A')} ({risk.get('risk_level', 'Unknown')})\n\n")
                
                # Write CVE findings
                if component.get('cve_findings'):
                    f.write("#### CVE Vulnerabilities\n\n")
                    for finding in component['cve_findings']:
                        f.write(f"- **{finding['id']}** ({finding['severity']})\n")
                        f.write(f"  - {finding['description']}\n")
                        if finding.get('details', {}).get('references'):
                            f.write("  - References:\n")
                            for ref in finding['details']['references']:
                                f.write(f"    - {ref}\n")
                        f.write("\n")
                
                # Write CWE findings
                if component.get('cwe_findings'):
                    f.write("#### CWE Weaknesses\n\n")
                    for finding in component['cwe_findings']:
                        f.write(f"- **{finding['id']}** ({finding['severity']})\n")
                        f.write(f"  - {finding['description']}\n")
                        f.write("\n")
                
                # Write CAPEC findings
                if component.get('capec_findings'):
                    f.write("#### CAPEC Attack Patterns\n\n")
                    for finding in component['capec_findings']:
                        f.write(f"- **{finding['id']}** ({finding['severity']})\n")
                        f.write(f"  - {finding['description']}\n")
                        f.write("\n")
                
                f.write("---\n\n")
        
        return output_file
    
    def _generate_summary(self, components: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate a summary of the analysis results."""
        total_vulnerabilities = 0
        components_with_vulnerabilities = 0
        risk_distribution = {
            'Critical': 0,
            'High': 0,
            'Medium': 0,
            'Low': 0,
            'Minimal': 0
        }
        
        for component in components:
            has_vulnerabilities = False
            
            # Count CVE findings
            cve_findings = component.get('cve_findings', [])
            total_vulnerabilities += len(cve_findings)
            if cve_findings:
                has_vulnerabilities = True
            
            # Count CWE findings
            cwe_findings = component.get('cwe_findings', [])
            total_vulnerabilities += len(cwe_findings)
            if cwe_findings:
                has_vulnerabilities = True
            
            # Count CAPEC findings
            capec_findings = component.get('capec_findings', [])
            total_vulnerabilities += len(capec_findings)
            if capec_findings:
                has_vulnerabilities = True
            
            if has_vulnerabilities:
                components_with_vulnerabilities += 1
            
            # Update risk distribution
            risk_level = component.get('risk', {}).get('risk_level', 'Minimal')
            risk_distribution[risk_level] += 1
        
        return {
            'total_components': len(components),
            'components_with_vulnerabilities': components_with_vulnerabilities,
            'total_vulnerabilities': total_vulnerabilities,
            'risk_distribution': risk_distribution
        }

# Global report generator instance
report_generator = ReportGenerator() 