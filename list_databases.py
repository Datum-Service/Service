from google.cloud import firestore_admin_v1
from google.oauth2 import service_account

# Path to your service account JSON
SERVICE_ACCOUNT_FILE = 'datum-service-system-firebase-adminsdk-fbsvc-c2f5678eb2.json'

# Authenticate
credentials = service_account.Credentials.from_service_account_file(
    SERVICE_ACCOUNT_FILE
)

# Firestore Admin client
client = firestore_admin_v1.FirestoreAdminClient(credentials=credentials)

# Replace with your project ID
project_id = 'datum-service-system'
project_path = f"projects/{project_id}"

# List all databases
try:
    response = client.list_databases(request={"parent": project_path})
    print("Databases in project:")
    for db in response.databases:   # <-- use .databases here
        print(f" - {db.name}  |  type: {db.type_}")
except Exception as e:
    print("Error listing databases:", e)
