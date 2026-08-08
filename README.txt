AWS real integration setup

1. Install dependencies
   npm install

2. Create .env from .env.example

3. Configure AWS credentials using one of these methods:
   - aws configure
   - set AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION
   - or use an attached IAM role if deployed on AWS

4. Required IAM permission:
   cloudtrail:LookupEvents

5. Start app
   npm start

6. Open http://localhost:3000

7. In AI Analyzer, click "Fetch AWS CloudTrail" to load real CloudTrail events.

Notes:
- This is real AWS integration for CloudTrail events.
- It does NOT put AWS keys in the frontend.
- If Claude billing is unavailable, analysis falls back to local logic.
