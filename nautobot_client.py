import os, requests, urllib3, logging
from dotenv import load_dotenv
from pynautobot import api

# Load environment variables
load_dotenv("settings/.env")

# Setup basic logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler("nautobot_api_connection.log"),
        # logging.StreamHandler()
    ]
)

# Initialize the Nautobot variables from environment
NAUTOBOT_URL = os.getenv("NAUTOBOT_URL")
NAUTOBOT_TOKEN = os.getenv("NAUTOBOT_TOKEN")
NAUTOBOT_GRAPHQL_URL = os.getenv("NAUTOBOT_GRAPHQL_URL")

class NautobotClient:
    """
    A resusable client for interacting with Nautobot instance API.
    """
    def __init__(self):
        self.base_url = NAUTOBOT_URL
        self.token = NAUTOBOT_TOKEN
        self.headers = {
            "Authorization": f"Token {self.token}",
            "Content-Type": "application/json",
            "Accept": "application/json"
        }

        if not self.token or not self.base_url:
            raise ValueError("API token and base URL MUST be provided.")
    
    def get_device_id(self, device_name):
        """
        Fetch the device ID by its name.
        """
        url = f"{self.base_url.rstrip('/')}/api/dcim/devices/"
        params = {"name": device_name}

        # logging.info(f"Fetching device ID for name: {device_name}")
        # logging.info(f"Request URL: {url}")
        # logging.info(f"Request Parameters: {params} ")

        try:
            response = requests.get(url, headers=self.headers, params=params)

            # logging.info(f"Response Status Code: {response.status_code}")

            if response.status_code == 200:
                results = response.json().get("results",[])
                if results:
                    device_id = results[0].get("id")
                    logging.info(f"Device ID for {device_name}: {device_id}")

                    return device_id
                logging.error(f"No device found with name: {device_name}")
            else:
                logging.error(f"Failed tp fetch device ID Status Code: {response.status_code}")
        except Exception as e:
            logging.error(f"Error fetching device ID: {e}")
        return None
    
    def get_device_details(self, device_name):
        """
        Fetch detailed information about a device using the GraphQL API.
        """
        try:
            if not self.base_url:
                raise ValueError("GraphQL endpoint URL MUST be provided.")
            # logging.info(f"Fetching device details for name: {device_name}")
            nautobot_api = api(url=self.base_url, token=self.token)
            device_id = self.get_device_id(device_name)
            if not device_id:
                logging.error(f"Cannot fetch details for {device_name} because device ID could not be found.")
                return None
            
            # GraphQL query to fetch device details
            query = """ query ($device_id: ID!) {
                            device(id:$device_id)
                            {
                            hostname: name
                                role {
                                name
                                }
                                primary_ip4 {
                                address
                                host
                                }
                                status {name}
                                serial
                                device_type {
                                model
                                manufacturer {
                                    name
                                }
                                }
                                platform {
                                name
                                }
                                interfaces {
                                name
                                mgmt_only
                                ip_addresses {
                                    address
                                }
                                connected_interface {
                                    name
                                    device {
                                    name
                                    }
                                }
                                }
                            }
                            }  
                            """
            variables = {"device_id": device_id}
            response = nautobot_api.graphql.query(query=query, variables=variables)
            
            # Convert response to dict - response.json is a method, call it
            response_data = response.json() if callable(response.json) else response.json
            device_data = response_data.get("data", {}).get("device", {})

            extracted_details = {
                "hostname": device_data.get("hostname"),
                "role": device_data.get("role", {}).get("name"),
                "primary_ip4": device_data.get("primary_ip4", {}).get("address"),
                "device_type": device_data.get("device_type", {}).get("model"),
                "serial": device_data.get("serial"),
                "vendor": device_data.get("device_type", {}).get("manufacturer", {}).get("name"),
                "platform": device_data.get("platform", {}).get("name"),
                "status": device_data.get("status", {}).get("name")
            }
            return extracted_details
                 
        except Exception as e:
            logging.error(f"Error fetching device details: {e}")
            import traceback
            logging.error(f"Traceback: {traceback.format_exc()}")
            return None


# Create a module-level instance for convenience
_client = NautobotClient()

# Module-level wrapper functions
def get_device_id(device_name):
    """Wrapper function to get device ID."""
    return _client.get_device_id(device_name)

def get_device_details(device_name):
    """Wrapper function to get device details."""
    return _client.get_device_details(device_name)