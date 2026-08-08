const express = require('express');
const path = require('path');
require('dotenv').config();
const { CloudTrailClient, LookupEventsCommand } = require('@aws-sdk/client-cloudtrail');

const app = express();
const PORT = process.env.PORT || 3000;
const AWS_REGION = process.env.AWS_REGION || 'ap-south-1';
const ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY;
const MODEL = process.env.ANTHROPIC_MODEL || 'claude-3-5-sonnet-20241022';

app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function getCloudTrailClient() {
  return new CloudTrailClient({ region: AWS_REGION });
}

async function fetchCloudTrailLogs(maxResults = 10) {
  const client = getCloudTrailClient();
  const command = new LookupEventsCommand({ MaxResults: maxResults });
  const response = await client.send(command);
  const events = response.Events || [];

  if (!events.length) {
    return 'No recent CloudTrail events were returned by AWS.';
  }

  return events.map((event) => {
    const time = event.EventTime ? new Date(event.EventTime).toISOString() : 'unknown-time';
    const user = event.Username || 'unknown-user';
    const name = event.EventName || 'unknown-event';
    const source = event.EventSource || 'unknown-source';
    const raw = String(event.CloudTrailEvent || '').replace(/\s+/g, ' ').slice(0, 220);
    return `${time} CloudTrail user=${user} event=${name} source=${source} details=${raw}`;
  }).join('\n');
}

function shouldUseFallback(error) {
  const msg = String(error?.message || '').toLowerCase();
  return (
    !ANTHROPIC_API_KEY ||
    msg.includes('credit balance is too low') ||
    msg.includes('purchase credits') ||
    msg.includes('invalid x-api-key') ||
    msg.includes('api key') ||
    msg.includes('billing') ||
    msg.includes('rate limit')
  );
}

function extractIPs(text) {
  const matches = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
  return [...new Set(matches)];
}

function fallbackAnalyze(logs) {
  const lower = logs.toLowerCase();
  const ips = extractIPs(logs);
  let classification = 'Suspicious Activity';
  let severity = 'Medium';
  let pattern = 'General anomalous behavior observed in logs.';
  const immediate = [];
  const playbook = [];

  const failedPasswordCount = (lower.match(/failed password|login failed/g) || []).length;
  const portScanHits = (lower.match(/nmap|port scan|syn scan|scan/g) || []).length;
  const impossibleTravelHits = (lower.match(/impossible travel|new country|geo|geolocation/g) || []).length;
  const cloudtrailHits = (lower.match(/cloudtrail|assumerole|consolelogin|securitygroup|authorizesecuritygroup/g) || []).length;

  if (failedPasswordCount >= 3 || (lower.includes('ssh') && lower.includes('failed password'))) {
    classification = 'SSH Brute Force Attempt';
    severity = failedPasswordCount >= 8 ? 'High' : 'Medium';
    pattern = `Repeated authentication failures against SSH service detected${ips.length ? ` from ${ips[0]}` : ''}. This suggests password spraying or brute-force login attempts.`;
    immediate.push(
      'Block or rate-limit the attacking source IP at firewall / security group level.',
      'Disable password-based SSH logins and enforce SSH keys + MFA for admin access.',
      'Check whether any login attempt succeeded after the failure burst.'
    );
    playbook.push(
      'Review auth logs around the same timestamps for successful login events.',
      'Inspect the targeted accounts for privilege level and recent password changes.',
      'Add fail2ban / WAF / IDS rule threshold for repeated SSH failures.'
    );
  } else if (portScanHits >= 2) {
    classification = 'Port Scanning / Reconnaissance';
    severity = 'Medium';
    pattern = 'Sequential probing behavior suggests host and service enumeration.';
    immediate.push(
      'Block or throttle the scanning source.',
      'Verify exposed ports and close unnecessary services.',
      'Check whether scanning was followed by exploit attempts.'
    );
    playbook.push(
      'Compare destination ports against approved service inventory.',
      'Inspect IDS / firewall logs for follow-on connections.',
      'Tune detection thresholds for scan bursts.'
    );
  } else if (impossibleTravelHits > 0) {
    classification = 'Impossible Travel / Account Risk';
    severity = 'High';
    pattern = 'User sign-in context suggests geographically improbable access within a short time window.';
    immediate.push(
      'Challenge the session with MFA and revoke suspicious refresh tokens.',
      'Review user sign-in history and device posture.',
      'Temporarily lock the account if compromise is suspected.'
    );
    playbook.push(
      'Correlate login IPs, timestamps, and device fingerprints.',
      'Check for mailbox rules, role changes, or persistence after login.',
      'Reset credentials and review conditional access policies.'
    );
  } else if (cloudtrailHits > 0) {
    classification = 'Cloud Control Plane Activity';
    severity = 'Medium';
    pattern = 'CloudTrail control-plane events detected. Review for IAM, console, or security group anomalies.';
    immediate.push(
      'Validate whether the user, role, and source IP are expected.',
      'Check for risky actions like ConsoleLogin, AssumeRole, or security group changes.',
      'Review related IAM permissions and recent cloud activity.'
    );
    playbook.push(
      'Correlate CloudTrail events with IAM and GuardDuty findings.',
      'Inspect resource changes for persistence or exposure.',
      'Revert unauthorized changes and rotate affected credentials.'
    );
  } else {
    immediate.push(
      'Validate whether the source activity is expected or whitelisted.',
      'Correlate with firewall, auth, and application logs.',
      'Increase monitoring for repeated occurrences.'
    );
    playbook.push(
      'Tag the event for triage and compare with historical baseline.',
      'Review host, account, and network context.',
      'Promote to a higher severity only if repetition or privilege abuse is confirmed.'
    );
  }

  const contextLine = ips.length
    ? `Observed source IP(s): ${ips.join(', ')}. Geo lookup is not available in local mode.`
    : 'No clear IP extracted from the log sample. Geo lookup is not available in local mode.';

  return [
    '⚠️ LOCAL ANALYSIS RESPONSE',
    '',
    `1. 🎯 THREAT CLASSIFICATION: ${classification} — Severity: ${severity}`,
    `2. 🔍 ATTACK PATTERN: ${pattern}`,
    `3. 🌍 CONTEXT: ${contextLine}`,
    '4. ⚡ IMMEDIATE ACTIONS:',
    ...immediate.map((x, i) => `   ${i + 1}. ${x}`),
    '5. 📋 PLAYBOOK:',
    ...playbook.map((x, i) => `   ${i + 1}. ${x}`)
  ].join('\n');
}

function fallbackChat(question) {
  return [
    '⚠️ LOCAL ASSISTANT RESPONSE',
    '',
    `Question: ${question}`,
    'This project supports AWS CloudTrail ingestion through the backend and local threat-analysis fallback when external AI is unavailable.',
    'Use the AI Analyzer to fetch CloudTrail events or paste SSH/system logs for analysis.'
  ].join('\n');
}

async function callAnthropic(system, userContent, maxTokens = 1000) {
  if (!ANTHROPIC_API_KEY) throw new Error('Missing ANTHROPIC_API_KEY');

  const response = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-api-key': ANTHROPIC_API_KEY,
      'anthropic-version': '2023-06-01'
    },
    body: JSON.stringify({
      model: MODEL,
      max_tokens: maxTokens,
      system,
      messages: [{ role: 'user', content: userContent }]
    })
  });

  const data = await response.json();
  if (!response.ok) {
    const message = data?.error?.message || data?.error || 'Anthropic API request failed.';
    const err = new Error(message);
    err.statusCode = response.status;
    throw err;
  }
  return data?.content?.[0]?.text || 'No response was returned by the AI service.';
}

app.get('/api/aws/cloudtrail', async (_req, res) => {
  try {
    const logs = await fetchCloudTrailLogs(10);
    res.json({ logs, source: 'aws-cloudtrail', region: AWS_REGION });
  } catch (error) {
    console.error('AWS CloudTrail fetch error:', error);
    res.status(500).json({
      error: 'Unable to fetch AWS CloudTrail events. Check AWS credentials, region, CloudTrail availability, and IAM permissions.'
    });
  }
});

app.post('/api/analyze', async (req, res) => {
  try {
    const logs = (req.body?.logs || '').trim();
    if (!logs) return res.status(400).json({ error: 'Please provide log data to analyze.' });

    const system = `You are a Cloud Intrusion Detection System (Cloud IDS) AI analyst. Analyze the provided logs and respond with:
1. 🎯 THREAT CLASSIFICATION: Type and severity (Critical/High/Medium/Low)
2. 🔍 ATTACK PATTERN: What the attacker is doing
3. 🌍 CONTEXT: IP/geo context if recognizable
4. ⚡ IMMEDIATE ACTIONS: Top 3 response steps
5. 📋 PLAYBOOK: Recommended investigation steps

Be concise, technical, and actionable. Use bullet points.`;

    try {
      const text = await callAnthropic(system, `Analyze these cloud/system logs for security threats:\n\n${logs}`, 1000);
      return res.json({ text, mode: 'live' });
    } catch (error) {
      if (shouldUseFallback(error)) return res.json({ text: fallbackAnalyze(logs), mode: 'local' });
      throw error;
    }
  } catch (error) {
    console.error('Analyze error:', error);
    res.status(error.statusCode || 500).json({ error: error.message || 'Analysis failed.' });
  }
});

app.post('/api/chat', async (req, res) => {
  try {
    const question = (req.body?.question || '').trim();
    if (!question) return res.status(400).json({ error: 'Please enter a question.' });

    const system = 'You are a Cloud IDS security assistant embedded in a Cloud Intrusion Detection System dashboard. Answer questions about cloud security, intrusion detection, threat response, and security operations concisely and technically.';

    try {
      const text = await callAnthropic(system, question, 1000);
      return res.json({ text, mode: 'live' });
    } catch (error) {
      if (shouldUseFallback(error)) return res.json({ text: fallbackChat(question), mode: 'local' });
      throw error;
    }
  } catch (error) {
    console.error('Chat error:', error);
    res.status(error.statusCode || 500).json({ error: error.message || 'Chat request failed.' });
  }
});

app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'cloud-ids.html'));
});

app.listen(PORT, () => {
  console.log(`Cloud IDS app running at http://localhost:${PORT}`);
  console.log(`AWS region: ${AWS_REGION}`);
});
