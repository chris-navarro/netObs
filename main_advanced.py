"""
Network Observability Main Script
Network Device Analysis with MongoDB Integration
"""
import os, sys, time, json, logging, warnings, yaml
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.panel import Panel
from scrapli import Scrapli
from dotenv import load_dotenv
from concurrent.futures import ThreadPoolExecutor, as_completed 

load_dotenv("settings/.env")

# Suppress Scrapli "Authentication Warning!" which is informational when no
# secondary (enable/privilege) password is not provided. If your devices require
# an enable password, set DEVICE_ENABLE_PASSWORD in settings/.env to silence
# the warning without filtering.
# Ignore Scrapli's multi-line authentication informational warning coming from
# the helper module. This is targeted to the scrapli.helper module so other
# UserWarnings are not affected.
warnings.filterwarnings("ignore", category=UserWarning, module=r"scrapli\.helper")

# Import existing modules
from nautobot_client import get_device_details, get_device_id
from device_analyzer import DeviceNetworkAnalyzer
from dataclasses import asdict

# Import new modules
from protocol_analyzers import ComprehensiveProtocolAnalyzer
from mongodb_telemetry import MongoDBTelemetryClient, push_telemetry

# Initialize logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    # handlers=[
    #     logging.FileHandler("main_advanced.log"),
    #     logging.StreamHandler()
    # ]
)

console = Console()

def fetch_device_details(hostname: str):
    """
    Fetch and print detailed information about a device given its hostname.
    """
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
        console=console
    ) as progress:
        task = progress.add_task(f"Fetching Nautobot details for device: {hostname}", total=1)
        try:
            logging.info(f"Starting to fetch details for device: {hostname}")
            device_details = get_device_details(hostname)
            if not device_details:
                logging.warning(f"No details found for device: {hostname}")
                console.print(f"[yellow]⚠ No Nautobot details found for device: {hostname}[/yellow]")
                return None

            progress.update(task, advance=1)
            return device_details
        except Exception as e:
            progress.update(task, advance=1)
            console.print(f"[red]✗ Error fetching details for device: {hostname} - {e}[/red]")
            logging.error(f"Error fetching details for device: {hostname} - {e}")
            return None

def run_core_analysis(hostname: str, host_ip: str, device_os: str):
    """
    Run core routing and BGP analysis.
    """
    console.print("\n[bold cyan]═══ CORE ANALYSIS (Routing & BGP) ═══[/bold cyan]")
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
        console=console
    ) as progress:
        task = progress.add_task("Running core network analysis...", total=1)
        try:
            analyzer = DeviceNetworkAnalyzer(
                hostname=hostname,
                host_ip=host_ip,
                device_os=device_os,
                username=os.getenv("DEVICE_USERNAME"),
                password=os.getenv("DEVICE_PASSWORD")
            )
            
            # Run full analysis
            analysis_result = analyzer.run_full_analysis()
            progress.update(task, advance=1)
            
            return analysis_result
        except Exception as e:
            progress.update(task, advance=1)
            console.print(f"[red]✗ Core analysis error: {e}[/red]")
            logging.error(f"Core analysis failed: {e}")
            return None


def run_ccie_protocol_analysis(hostname: str, host_ip: str, device_os: str):
    """
    Run comprehensive network-layer protocol analysis
    """
    console.print("\n[bold cyan]═══ NETWORK PROTOCOL ANALYSIS (8 Protocols) ═══[/bold cyan]")
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
        console=console
    ) as progress:
        task = progress.add_task("Running network protocol analysis...", total=1)
        try:     
            # Establish connection
            conn = Scrapli(
                host=host_ip,
                auth_username=os.getenv("DEVICE_USERNAME", "admin"),
                auth_password=os.getenv("DEVICE_PASSWORD", "admin"),
                # Optional enable/privileged password - set DEVICE_ENABLE_PASSWORD in settings/.env.
                # If the device does not require an enable password, leave blank or unset;
                # treat empty string as None so Scrapli will attempt enable without a password.
                auth_secondary=(os.getenv("DEVICE_ENABLE_PASSWORD") or None),
                platform=_map_os_to_scrapli_platform(device_os),
                transport="paramiko",
                auth_strict_key=False,
                ssh_config_file=False,
                timeout_socket=30
            )
            conn.open()
            
            # Run comprehensive analyzer
            comprehensive_analyzer = ComprehensiveProtocolAnalyzer(
                hostname=hostname,
                host_ip=host_ip,
                device_os=device_os,
                conn=conn
            )
            
            protocol_results = comprehensive_analyzer.run_all_analysis()
            
            conn.close()
            progress.update(task, advance=1)
            
            return protocol_results
        except Exception as e:
            progress.update(task, advance=1)
            console.print(f"[yellow]⚠ Network protocol analysis skipped: {e}[/yellow]")
            logging.warning(f"Network protocol analysis failed: {e}")
            return None

def export_to_json(hostname: str, analysis_data: dict, filename_prefix: str = "advanced"):
    """
    Export analysis results to JSON file in data/ directory
    Maintains backward compatibility with original export format
    """
    try:
        # Ensure data directory exists
        os.makedirs("data", exist_ok=True)
        
        # Convert DeviceAnalysis dataclass to dict if present
        core_analysis = analysis_data.get("core_analysis")
        if core_analysis and hasattr(core_analysis, '__dataclass_fields__'):
            core_analysis = asdict(core_analysis)
        else:
            core_analysis = core_analysis or {}
        
        # Create comprehensive analysis JSON
        now_iso = datetime.now().isoformat()
        export_data = {
            "timestamp": now_iso,
            "time": now_iso,  # For Grafana time series compatibility
            "hostname": hostname,
            "analysis_type": "comprehensive_advanced",
            "core_analysis": core_analysis,
            "protocol_analysis": analysis_data.get("protocol_analysis", {}),
            "summary": {
                "total_issues": analysis_data.get("total_issues", 0),
                "total_recommendations": analysis_data.get("total_recommendations", 0),
                "protocols_analyzed": 8,
                "data_retention_days": 90
            }
        }
        
        # Save to JSON
        filename = f"data/{hostname}_{filename_prefix}_analysis.json"
        with open(filename, 'w') as f:
            json.dump(export_data, f, indent=2)
        
        console.print(f"[green]✓ Analysis exported to: {filename}[/green]")
        logging.info(f"Analysis exported to {filename}")
        
        return filename
    except Exception as e:
        console.print(f"[red]✗ Error exporting to JSON: {e}[/red]")
        logging.error(f"JSON export failed: {e}")
        return None


def push_to_mongodb(hostname: str, analysis_data: dict, device_id: str = None, site: str = None, role: str = None,
                  mongo_host: str = "192.168.0.50", mongo_port: int = 27017,
                  mongo_username: str = None, mongo_password: str = None):
    """
    Push Device analysis results to MongoDB
    """
    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            transient=True,
            console=console
        ) as progress:
            task = progress.add_task(f"Pushing to MongoDB ({mongo_host}:{mongo_port})...", total=1)
            
            # Initialize MongoDB client with credentials
            mongo_client = MongoDBTelemetryClient(
                host=mongo_host,
                port=mongo_port,
                database="Net_Observability",
                collection="Telemetry",
                username=mongo_username,
                password=mongo_password
            )
            
            # Check if connection successful (use 'is None' instead of 'not' for MongoDB collection)
            if mongo_client.collection is None:
                progress.update(task, advance=1)
                console.print("[yellow]⚠ MongoDB connection failed - skipping push[/yellow]")
                return False
            
            # Initialize counter
            pushed_count = 0
            
            # Push each protocol analysis
            protocol_results = analysis_data.get("protocol_analysis", {}).get("analyses", {})
            
            # Push core routing analysis (BGP, OSPF, EIGRP, RIP, Static)
            core_analysis = analysis_data.get("core_analysis")
            if core_analysis:
                routing_data = {
                    "total_routes": getattr(core_analysis, 'total_routes', 0),
                    "bgp_routes": getattr(core_analysis, 'bgp_routes', 0),
                    "bgp_valid_routes": getattr(core_analysis, 'bgp_valid_routes', 0),
                    "bgp_active_routes": getattr(core_analysis, 'bgp_active_routes', 0),
                    "connected_routes": getattr(core_analysis, 'connected_routes', 0),
                    "static_routes": getattr(core_analysis, 'static_routes', 0),
                    "route_analysis": getattr(core_analysis, 'route_analysis', {}),
                    "bgp_analysis": getattr(core_analysis, 'bgp_analysis', {}),
                    "recommendations": getattr(core_analysis, 'recommendations', [])
                }
                mongo_client.push_routing_analysis(
                    hostname=hostname,
                    routing_data=routing_data,
                    device_id=device_id,
                    site=site,
                    role=role
                )
                pushed_count += 1
            
            # Port-Channel
            if protocol_results.get("port_channels"):
                mongo_client.push_redundancy_analysis(
                    hostname=hostname,
                    redundancy_data=protocol_results["port_channels"],
                    protocol_type="Port-Channel",
                    device_id=device_id,
                    site=site,
                    role=role
                )
                pushed_count += 1
            
            # STP
            if protocol_results.get("stp"):
                mongo_client.push_redundancy_analysis(
                    hostname=hostname,
                    redundancy_data=protocol_results["stp"],
                    protocol_type="STP",
                    device_id=device_id,
                    site=site,
                    role=role
                )
                pushed_count += 1
            
            # HSRP
            if protocol_results.get("hsrp"):
                mongo_client.push_redundancy_analysis(
                    hostname=hostname,
                    redundancy_data=protocol_results["hsrp"],
                    protocol_type="HSRP",
                    device_id=device_id,
                    site=site,
                    role=role
                )
                pushed_count += 1
            
            # VLAN
            if protocol_results.get("vlans"):
                mongo_client.push_vlan_analysis(
                    hostname=hostname,
                    vlan_data=protocol_results["vlans"],
                    device_id=device_id,
                    site=site,
                    role=role
                )
                pushed_count += 1
            
            # Multicast
            if protocol_results.get("multicast"):
                mongo_client.push_multicast_analysis(
                    hostname=hostname,
                    multicast_data=protocol_results["multicast"],
                    device_id=device_id,
                    site=site,
                    role=role
                )
                pushed_count += 1
            
            # SNMP
            if protocol_results.get("snmp_audit"):
                mongo_client.push_snmp_analysis(
                    hostname=hostname,
                    snmp_data=protocol_results["snmp_audit"],
                    device_id=device_id,
                    site=site,
                    role=role
                )
                pushed_count += 1
            
            # NetFlow
            if protocol_results.get("netflow"):
                mongo_client.push_netflow_analysis(
                    hostname=hostname,
                    netflow_data=protocol_results["netflow"],
                    device_id=device_id,
                    site=site,
                    role=role
                )
                pushed_count += 1
            
            # UDLD
            if protocol_results.get("udld"):
                mongo_client.push_udld_analysis(
                    hostname=hostname,
                    udld_data=protocol_results["udld"],
                    device_id=device_id,
                    site=site,
                    role=role
                )
                pushed_count += 1
            
            # Advanced Interface Analysis (speed, duplex, errors, etc.)
            # Note: This would be populated from advanced_analyzer if integrated
            # For now, we recommend adding this from advanced_analyzer output
            protocol_analysis = analysis_data.get("protocol_analysis", {})
            if protocol_analysis and "analyses" in protocol_analysis:
                # Check if interface analysis exists from advanced_analyzer
                interface_analysis = protocol_analysis.get("analyses", {}).get("interfaces")
                if interface_analysis:
                    mongo_client.push_advanced_interface_analysis(
                        hostname=hostname,
                        interface_analysis=interface_analysis,
                        device_id=device_id,
                        site=site,
                        role=role
                    )
                    pushed_count += 1
            
            mongo_client.close()
            progress.update(task, advance=1)
            
            console.print(f"[green]✓ Pushed {pushed_count} analyses to MongoDB[/green]")
            logging.info(f"Successfully pushed {pushed_count} analyses to MongoDB")
            
            return True
    except Exception as e:
        console.print(f"[yellow]⚠ MongoDB push error: {e}[/yellow]")
        logging.warning(f"MongoDB push failed: {e}")
        return False


def display_summary(hostname: str, core_analysis, protocol_analysis):
    """
    Display comprehensive analysis summary
    """
    console.print("\n" + "="*80)
    console.print(f"[bold blue]NETWORK ANALYSIS SUMMARY: {hostname}[/bold blue]")
    console.print("="*80)
    
    # Core Analysis Summary
    if core_analysis:
        summary_table = Table(title="Network Analysis Results", show_header=True)
        summary_table.add_column("Metric", style="cyan")
        summary_table.add_column("Value", style="green")
        
        summary_table.add_row("Total Routes", str(core_analysis.total_routes))
        summary_table.add_row("BGP Routes", str(core_analysis.bgp_routes))
        summary_table.add_row("BGP Valid Routes", str(getattr(core_analysis, 'bgp_valid_routes', 0)))
        summary_table.add_row("BGP Active Routes", str(getattr(core_analysis, 'bgp_active_routes', 0)))
        summary_table.add_row("Connected Routes", str(core_analysis.connected_routes))
        summary_table.add_row("Static Routes", str(core_analysis.static_routes))
        summary_table.add_row("Recommendations", str(len(core_analysis.recommendations)))
        
        console.print(summary_table)
    
    # Protocol Analysis Summary
    if protocol_analysis:
        protocol_table = Table(title="Protocol Analysis Results", show_header=True)
        protocol_table.add_column("Protocol", style="cyan")
        protocol_table.add_column("Status", style="green")
        
        analyses = protocol_analysis.get("analyses", {})
        
        protocols = {
            "port_channels": "Port-Channel/LAG",
            "stp": "STP/RSTP/MSTP",
            "hsrp": "HSRP",
            "vlans": "VLAN",
            "multicast": "Multicast (PIM/IGMP)",
            "snmp_audit": "SNMP Audit",
            "netflow": "NetFlow",
            "udld": "UDLD"
        }
        
        for key, label in protocols.items():
            if key in analyses:
                issues = len(analyses[key].get("issues", []))
                status = f"[red]⚠ {issues} issues[/red]" if issues > 0 else "[green]✓ Healthy[/green]"
                protocol_table.add_row(label, status)
        
        console.print(protocol_table)
        
        # Issues Summary
        total_issues = protocol_analysis.get("total_issues", 0)
        if total_issues > 0:
            console.print(f"\n[red]🔴 Total Issues Found: {total_issues}[/red]")
            
            if protocol_analysis.get("issues_summary"):
                issues_table = Table(title="Top Issues Detected", show_header=True)
                issues_table.add_column("Issue", style="yellow")
                
                for issue in protocol_analysis["issues_summary"][:5]:
                    issues_table.add_row(str(issue))
                
                console.print(issues_table)
    
    console.print("\n" + "="*80)

def _map_os_to_scrapli_platform(device_os: str) -> str:
    """Map device OS to Scrapli platform."""
    os_mapping = {
        "ios": "cisco_iosxe",
        "iosxe": "cisco_iosxe",
        "iosxr": "cisco_iosxr",
        "nxos": "cisco_nxos",
        "eos": "arista_eos",
        "eosxe": "arista_eos",
        "junos": "juniper_junos"
    }
    return os_mapping.get(device_os.lower(), "cisco_iosxe")

def main():
    """
    Main entry point for advanced network observability analysis
    """
    start_time = time.time()
    
    console.print("\n[bold cyan]Device Selection[/bold cyan]")
    mode = input("Run analysis for [1] single device or [2] multiple devices (YAML file)? Enter 1 or 2: ").strip()
    devices = []
    if mode == "2":
        yaml_path = input("Enter path to YAML file with device list: ").strip()
        try:
            with open(yaml_path, 'r') as f:
                yaml_data = yaml.safe_load(f)
            for entry in yaml_data.get("devices", []):
                devices.append(entry)
            if not devices:
                console.print("[red]✗ No devices found in YAML file[/red]")
                sys.exit(1)
        except Exception as e:
            console.print(f"[red]✗ Error reading YAML file: {e}[/red]")
            sys.exit(1)
    else:
        hostname = input("\nEnter the hostname of the device to analyze: ").strip()
        if not hostname:
            console.print("[red]✗ Hostname is required[/red]")
            sys.exit(1)
        devices.append({"hostname": hostname})

    recommended_limit = 4
    if len(devices) > recommended_limit:
        console.print(f"[yellow]⚠ Recommended parallel device limit is {recommended_limit} for optimal performance on most laptops.[/yellow]")
        console.print(f"[yellow]You requested {len(devices)} devices. Execution will proceed, but may be slower or less stable.[/yellow]")

    def analyze_device(device):
        hostname = device.get("hostname")
        host_ip = device.get("ip")
        host_os = device.get("os")
        site = device.get("site")
        role = device.get("role")
        device_id = get_device_id(hostname)
        device_info = fetch_device_details(hostname)
        if device_info:
            host_ip = host_ip or device_info.get("primary_ip4", "N/A")
            if isinstance(host_ip, dict):
                host_ip = host_ip.get("address", host_ip.get("host", "N/A"))
            if "/" in str(host_ip):
                host_ip = str(host_ip).split('/')[0]
            host_os = host_os or device_info.get("platform", "N/A")
            site = site or device_info.get("site", {})
            if isinstance(site, dict):
                site = site.get("name", site.get("slug", None))
            role = role or device_info.get("role", {})
            if isinstance(role, dict):
                role = role.get("name", role.get("slug", None))
        else:
            if not host_ip:
                host_ip = input(f"[cyan]Enter device IP address for {hostname}:[/cyan] ").strip()
            if not host_os:
                host_os = input(f"[cyan]Enter device OS for {hostname} (ios/iosxe/nxos/eos/junos):[/cyan] ").strip() or "ios"
            site = None
            role = None
        if not host_ip or host_ip == "N/A":
            console.print(f"[red]✗ No IP address available for {hostname} - skipping[/red]")
            return None
        analysis_metadata = {
            "hostname": hostname,
            "host_ip": str(host_ip),
            "device_os": str(host_os),
            "device_id": device_id,
            "site": site,
            "role": role
        }
        core_analysis = None
        protocol_analysis = None
        try:
            core_analysis = run_core_analysis(hostname, str(host_ip), str(host_os))
            protocol_analysis = run_ccie_protocol_analysis(hostname, str(host_ip), str(host_os))
        except Exception as e:
            console.print(f"[red]✗ Analysis error for {hostname}: {e}[/red]")
        all_analysis = {
            "core_analysis": core_analysis,
            "protocol_analysis": protocol_analysis,
            "total_issues": protocol_analysis.get("total_issues", 0) if protocol_analysis else 0,
            "total_recommendations": protocol_analysis.get("total_recommendations", 0) if protocol_analysis else 0
        }
        display_summary(hostname, core_analysis, protocol_analysis)
        json_file = export_to_json(hostname, all_analysis, "advanced")
        if protocol_analysis:
            console.print("\n[bold cyan]═══ MONGODB TELEMETRY ═══[/bold cyan]")
            push_to_mongodb(
                hostname=hostname,
                analysis_data=all_analysis,
                device_id=device_id,
                site=site,
                role=role,
                mongo_host="192.168.0.50",
                mongo_port=27017,
                mongo_username=os.getenv("MONGO_USERNAME"),
                mongo_password=os.getenv("MONGO_PASSWORD")
            )
        return hostname


    results = []
    with ThreadPoolExecutor(max_workers=recommended_limit) as executor:
        future_to_device = {executor.submit(analyze_device, device): device for device in devices}
        for future in as_completed(future_to_device):
            device = future_to_device[future]
            try:
                result = future.result()
                results.append(result)
            except Exception as exc:
                console.print(f"[red]✗ Device {device.get('hostname')} generated an exception: {exc}[/red]")

    end_time = time.time()
    elapsed_time = end_time - start_time
    console.print("\n" + "="*80)
    console.print(f"[bold green]✓ ANALYSIS COMPLETE[/bold green]")
    console.print(f"[cyan]Elapsed Time: {elapsed_time:.2f} seconds[/cyan]")
    console.print(f"[cyan]JSON Export: data/<hostname>_advanced_analysis.json[/cyan]")
    console.print(f"[cyan]MongoDB Database: Net_Observability[/cyan]")
    console.print(f"[cyan]MongoDB Host: 192.168.0.50:27017[/cyan]")
    console.print("="*80)
    return 0

if __name__ == "__main__":
    sys.exit(main())
