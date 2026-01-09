import click
from typing import Optional
from ..utils.sbom_utils import sbom_utils
from ..analyzers.cve_analyzer import CVEAnalyzer
from ..analyzers.cwe_analyzer import CWEAnalyzer
from ..analyzers.capec_analyzer import CAPECAnalyzer
from ..scoring.risk_scorer import risk_scorer
from ..reporting.report_generator import report_generator
from ..core.config import config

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
def analyze(sbom_file: str, output: Optional[str] = None, format: str = 'json'):
    """Analyze a SBOM for vulnerabilities."""
    try:
        # Load SBOM
        sbom_data = sbom_utils.load_sbom(sbom_file)
        
        # Initialize analyzers
        cve_analyzer = CVEAnalyzer()
        cwe_analyzer = CWEAnalyzer()
        capec_analyzer = CAPECAnalyzer()
        
        # Analyze each component
        for component in sbom_data['components']:
            click.echo(f"Analyzing {component['name']}...")
            
            # Run analyzers
            component['cve_findings'] = cve_analyzer.analyze(component)
            component['cwe_findings'] = cwe_analyzer.analyze(component)
            component['capec_findings'] = capec_analyzer.analyze(component)
            
            # Calculate risk score
            component['risk'] = risk_scorer.calculate_component_risk(component)
        
        # Generate report
        if format == 'json':
            output_file = report_generator.generate_json_report(
                sbom_data['components'],
                output
            )
        else:
            output_file = report_generator.generate_markdown_report(
                sbom_data['components'],
                output
            )
        
        click.echo(f"Analysis complete. Report generated: {output_file}")
        
    except Exception as e:
        click.echo(f"Error during analysis: {str(e)}", err=True)

@cli.command()
@click.argument('target_path')
@click.option('--output', '-o', help='Output file path')
@click.option('--format', '-f', type=click.Choice(['json', 'markdown']), default='json')
def analyze_chain(target_path: str, output: Optional[str] = None, format: str = 'json'):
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

if __name__ == '__main__':
    cli() 