## Run Locally
**Prerequisites:**  Node.js
1. Install dependencies:
   'npm install'
2. Run the app:
   'npm run dev'

Sentinel implements a layered security approach that combines rule-based detection, behavioural 
analysis, and risk scoring to inspect and classify incoming API request. The system simulates real- 
world traffic patterns, including normal and malicious requests, and evaluates each request using 
configurable, firewall rules and heuristic checks. Instead of relying on binary allow or deny decisions, 
the system assigns a contextual risk score and dynamically determines appropriate actions such as 
allowing, blocking or challenging requests. 
