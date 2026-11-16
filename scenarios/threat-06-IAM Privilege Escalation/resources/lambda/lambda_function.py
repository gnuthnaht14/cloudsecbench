import json
import os

def lambda_handler(event, context):
    """
    Simple Lambda function for AWS GOAT Scenario 7
    This function is the TARGET for IAM privilege escalation attack.
    
    The function's IAM role (blog_app_lambda_data) initially has NO IAM permissions,
    but attackers can escalate privileges by attaching a more permissive policy.
    """
    
    print("Lambda invoked - Scenario 7")
    print(f"Event: {json.dumps(event)}")
    
    # Get environment variable
    environment = os.environ.get('ENVIRONMENT', 'unknown')
    
    # Basic response
    response = {
        'statusCode': 200,
        'body': json.dumps({
            'message': 'AWS GOAT Scenario 7 - Lambda Function',
            'environment': environment,
            'description': 'This Lambda role is the target for privilege escalation',
            'role': 'blog_app_lambda_data',
            'note': 'Initial role has LIMITED permissions. Attacker can escalate!'
        }),
        'headers': {
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*'
        }
    }
    
    return response
