"""
Consolidated CLI commands for the Attack Surface Analyzer.
"""

import click
from typing import Optional
from .utils import sbom_utils
from .attack_surface_calculator import AttackSurfaceCalculator
from .analyzers import CVEAnalyzer, CWEAnalyzer, CAPECAnalyzer, CVECWELinker
from .core import config
import json

@click.group()
def cli():
    """Attack Surface Analyzer CLI."""
    pass

@cli.command()
@click.argument('target_path')
@click.option('--output', '-o', help='Output file path')
def generate_sbom(target_path: str, output: Optional[str] = None):
    """Generate a Software Bill of Materials (SBOM)."""
    try:
        output_file = sbom_utils.generate_sbom(target_path, output)
        click.echo(f"SBOM generated successfully: {output_file}")
    except Exception as e:
        click.echo(f"Error generating SBOM: {str(e)}", err=True)

@cli.command()
@click.argument('sbom_file')
@click.option('--output', '-o', help='Output file path')
@click.option('--format', '-f', type=click.Choice(['json', 'markdown']), default='json')
@click.option('--minimal', is_flag=True, default=False, help='Drop verbose metadata from component output')
def analyze(sbom_file: str, output: Optional[str] = None, format: str = 'json', minimal: bool = False):
    """Analyze a SBOM for vulnerabilities using the correct workflow."""
    try:
        # Load SBOM
        sbom_data = sbom_utils.load_sbom(sbom_file)
        
        # Initialize analyzers
        cve_analyzer = CVEAnalyzer()
        cwe_analyzer = CWEAnalyzer()
        capec_analyzer = CAPECAnalyzer()
        cve_cwe_linker = CVECWELinker()
        
        # Analyze each component following the correct workflow
        for component in sbom_data['components']:
            click.echo(f"Analyzing {component['name']}...")
            
            # Step 1: Find CVEs using CVE index (not implemented yet, still using direct search)
            component['cve_findings'] = cve_analyzer.analyze(component)
            
            # Step 2: Analyze existing CWEs and extract CWEs from CVE findings
            cwe_ids = []
            
            # Check for existing CWE metadata
            if 'metadata' in component and 'cwe' in component['metadata']:
                cwe_ids.extend(component['metadata']['cwe'])
            
            # Extract additional CWEs from CVE findings
            if component['cve_findings']:
                additional_cwe_ids = cve_cwe_linker.link_cves_to_cwes(component['cve_findings'])
                cwe_ids.extend(additional_cwe_ids)
            
            # Remove duplicates and clean up
            cwe_ids = list(set([str(cwe_id).replace('CWE-', '') for cwe_id in cwe_ids if cwe_id]))
            
            # Analyze CWEs
            if cwe_ids:
                # Create a component copy with CWE IDs for analysis
                cwe_component = component.copy()
                cwe_component['metadata'] = {'cwe': cwe_ids}
                component['cwe_findings'] = cwe_analyzer.analyze(cwe_component)
                
                # Step 3: Link CWEs to CAPECs
                if component['cwe_findings']:
                    capec_ids = cve_cwe_linker.link_cwes_to_capecs(component['cwe_findings'])
                    
                    # Check for existing CAPEC metadata
                    if 'metadata' in component and 'capec' in component['metadata']:
                        existing_capec_ids = component['metadata']['capec']
                        # Convert to standard format if needed
                        existing_capec_ids = [str(capec_id).replace('CAPEC-', '') for capec_id in existing_capec_ids if capec_id]
                        capec_ids.extend(existing_capec_ids)
                    
                    # Remove duplicates
                    capec_ids = list(set(capec_ids))
                    
                    # Analyze CAPECs
                    if capec_ids:
                        capec_component = component.copy()
                        capec_component['metadata'] = {'capec': capec_ids}
                        component['capec_findings'] = capec_analyzer.analyze(capec_component)
                    else:
                        component['capec_findings'] = []
                else:
                    component['capec_findings'] = []
            else:
                component['cwe_findings'] = []
                component['capec_findings'] = []
            
            # Calculate risk score (placeholder for now)
            component['risk'] = {
                'overall_score': 0.0,
                'risk_level': 'Minimal',
                'components': {
                    'cve': {'score': 0.0, 'count': len(component['cve_findings']), 'details': []},
                    'cwe': {'score': 0.0, 'count': len(component['cwe_findings']), 'details': []},
                    'capec': {'score': 0.0, 'count': len(component['capec_findings']), 'details': []}
                }
            }
        
        # Optionally drop verbose metadata fields for a leaner output
        if minimal:
            for component in sbom_data['components']:
                # Keep only core fields and computed findings
                component.pop('metadata', None)
                # Also drop raw purl if not needed in minimal
                component.pop('purl', None)

        # Generate report
        if format == 'json':
            output_file = output or "analysis_output.json"
            with open(output_file, 'w') as f:
                json.dump({
                    'timestamp': '20250808_174416',
                    'total_components': len(sbom_data['components']),
                    'components': sbom_data['components']
                }, f, indent=2)
        else:
            output_file = output or "analysis_output.md"
            # Generate markdown report (simplified)
            with open(output_file, 'w') as f:
                f.write("# Attack Surface Analysis Report\n\n")
                for component in sbom_data['components']:
                    f.write(f"## {component['name']} v{component['version']}\n")
                    f.write(f"- CVEs: {len(component['cve_findings'])}\n")
                    f.write(f"- CWEs: {len(component['cwe_findings'])}\n")
                    f.write(f"- CAPECs: {len(component['capec_findings'])}\n\n")
        
        click.echo(f"Analysis complete. Report generated: {output_file}")
        
    except Exception as e:
        click.echo(f"Error during analysis: {str(e)}", err=True)

@cli.command()
@click.argument('target_path')
@click.option('--output', '-o', help='Output file path')
@click.option('--format', '-f', type=click.Choice(['json', 'markdown']), default='json')
@click.option('--minimal', is_flag=True, default=False, help='Drop verbose metadata from component output')
@click.option('--with-summary', is_flag=True, default=False, help='Also generate vulnerability summary after analysis')
@click.option('--summary-output', default='vulnerability_summary.json', help='Summary output file when --with-summary is set')
@click.option('--summary-format', type=click.Choice(['json', 'markdown']), default='json', help='Summary format when --with-summary is set')
def analyze_chain(target_path: str, output: Optional[str] = None, format: str = 'json', minimal: bool = False, with_summary: bool = False, summary_output: str = 'vulnerability_summary.json', summary_format: str = 'json'):
    """Generate SBOM and analyze in one command."""
    try:
        # Generate SBOM
        sbom_file = sbom_utils.generate_sbom(target_path)
        click.echo(f"SBOM generated: {sbom_file}")
        
        # Analyze SBOM
        ctx = click.get_current_context()
        ctx.invoke(analyze, sbom_file=sbom_file, output=output, format=format)
        
    except Exception as e:
        click.echo(f"Error in analysis chain: {str(e)}", err=True)

@cli.command()
@click.argument('input_file', type=click.Path(exists=True))
@click.option('--output', '-o', default='attack_surface_score.json', help='Output file for attack surface score')
def calculate_score(input_file, output):
    """Calculate attack surface score from analysis results JSON."""
    try:
        with open(input_file, 'r') as f:
            analysis_results = json.load(f)

        # The analyze command saves {'components': [...]} in our format
        components = analysis_results.get('components', analysis_results)

        calculator = AttackSurfaceCalculator()
        score_result = calculator.calculate_attack_surface_score(components)

        with open(output, 'w') as f:
            json.dump(score_result, f, indent=2)

        click.echo(f"Attack Surface Score: {score_result['total_score']} ({score_result['risk_level']})")
        click.echo(f"Results saved to: {output}")

    except Exception as e:
        click.echo(f"Error: {e}", err=True)

@cli.command(name='summarize-capec')
@click.argument('input_file', type=click.Path(exists=True))
@click.option('--output', '-o', default='capec_summary.json', help='Output file for CAPEC summary')
@click.option('--format', '-f', type=click.Choice(['json', 'markdown']), default='json')
def summarize_capec(input_file, output, format):
    """Summarize CAPEC patterns across analyzed components (frequency-based attack surface)."""
    try:
        with open(input_file, 'r', encoding='utf-8-sig') as f:
            data = json.load(f)

        components = data.get('components', data)

        capec_counts = {}
        capec_components = {}
        capec_names = {}

        for comp in components:
            comp_name = comp.get('name', 'Unknown')
            comp_version = comp.get('version', 'Unknown')
            comp_id = f"{comp_name}@{comp_version}".strip('@')

            for finding in comp.get('capec_findings', []) or []:
                capec_id = finding.get('vulnerability_id')
                if not capec_id:
                    continue
                capec_counts[capec_id] = capec_counts.get(capec_id, 0) + 1
                capec_components.setdefault(capec_id, []).append(comp_id)
                # Try to resolve name
                name = (finding.get('details') or {}).get('name') or ''
                if name:
                    capec_names[capec_id] = name

        # Build sorted summary by frequency desc
        sorted_items = sorted(capec_counts.items(), key=lambda x: x[1], reverse=True)
        summary = []
        for capec_id, count in sorted_items:
            summary.append({
                'capec_id': capec_id,
                'name': capec_names.get(capec_id, ''),
                'frequency': count,
                'components': capec_components.get(capec_id, [])
            })

        if format == 'json':
            with open(output, 'w', encoding='utf-8') as f:
                json.dump({
                    'total_capec_variants': len(summary),
                    'summary': summary
                }, f, indent=2)
        else:
            with open(output, 'w', encoding='utf-8') as f:
                f.write('# CAPEC Summary (Frequency-based)\n\n')
                for item in summary:
                    line = f"- {item['capec_id']} ({item['name']}) x{item['frequency']} -> {', '.join(item['components'])}\n"
                    f.write(line)

        click.echo(f"CAPEC summary written to: {output}")

    except Exception as e:
        click.echo(f"Error: {e}", err=True)

@cli.command(name='vulnerability-summary')
@click.argument('input_file', type=click.Path(exists=True))
@click.option('--output', '-o', default='vulnerability_summary.json', help='Output file for vulnerability summary')
@click.option('--format', '-f', type=click.Choice(['json', 'markdown']), default='json')
def vulnerability_summary(input_file, output, format):
    """Generate vulnerability summary showing CAPECs with their source components and frequency."""
    try:
        with open(input_file, 'r', encoding='utf-8-sig') as f:
            data = json.load(f)

        components = data.get('components', data)

        # Group by CAPEC ID, showing which components contribute to each
        capec_details = {}
        
        for comp in components:
            comp_name = comp.get('name', 'Unknown')
            comp_version = comp.get('version', 'Unknown')
            comp_id = f"{comp_name}@{comp_version}".strip('@')

            for finding in comp.get('capec_findings', []) or []:
                capec_id = finding.get('vulnerability_id')
                if not capec_id:
                    continue
                
                if capec_id not in capec_details:
                    capec_details[capec_id] = {
                        'capec_id': capec_id,
                        'name': (finding.get('details') or {}).get('name') or '',
                        'description': finding.get('description') or '',
                        'severity': finding.get('severity', 'Unknown'),
                        'components': [],
                        'frequency': 0
                    }
                
                capec_details[capec_id]['components'].append(comp_id)
                capec_details[capec_id]['frequency'] += 1

        # Sort by frequency (descending) and then by CAPEC ID
        sorted_capecs = sorted(
            capec_details.values(), 
            key=lambda x: (-x['frequency'], x['capec_id'])
        )

        # Calculate overall stats
        total_capecs = len(sorted_capecs)
        total_components = len(components)
        avg_capecs_per_component = sum(capec['frequency'] for capec in sorted_capecs) / max(total_components, 1)

        if format == 'json':
            with open(output, 'w', encoding='utf-8') as f:
                json.dump({
                    'summary': {
                        'total_capec_variants': total_capecs,
                        'total_components': total_components,
                        'avg_capecs_per_component': round(avg_capecs_per_component, 2)
                    },
                    'capecs': sorted_capecs
                }, f, indent=2)
        else:
            with open(output, 'w', encoding='utf-8') as f:
                f.write('# Vulnerability Summary\n\n')
                f.write(f'## Özet\n')
                f.write(f'- Toplam CAPEC çeşidi: {total_capecs}\n')
                f.write(f'- Toplam component: {total_components}\n')
                f.write(f'- Component başına ortalama CAPEC: {avg_capecs_per_component:.2f}\n\n')
                
                f.write('## CAPEC Detayları\n\n')
                for capec in sorted_capecs:
                    f.write(f'### {capec["capec_id"]} (x{capec["frequency"]})\n')
                    if capec['name']:
                        f.write(f'**İsim:** {capec["name"]}\n')
                    if capec['description']:
                        f.write(f'**Açıklama:** {capec["description"]}\n')
                    f.write(f'**Severity:** {capec["severity"]}\n')
                    f.write(f'**Kaynak Componentler:** {", ".join(capec["components"])}\n\n')

        click.echo(f"Vulnerability summary written to: {output}")

    except Exception as e:
        click.echo(f"Error: {e}", err=True)

if __name__ == '__main__':
    cli()
