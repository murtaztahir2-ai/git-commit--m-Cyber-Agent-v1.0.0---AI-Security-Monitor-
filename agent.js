require("dotenv").config();
const express = require("express");
const cron = require("node-cron");
const nodemailer = require("nodemailer");
const axios = require("axios");

const app = express();
app.use(express.json());

// Email setup
const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

// Send alert email
async function sendAlert(subject, message) {
  await transporter.sendMail({
    from: `"Cyber Agent 🛡️" <${process.env.EMAIL_USER}>`,
    to: process.env.ALERT_EMAIL,
    subject: `🚨 ${subject}`,
    html: `
      <div style="font-family: sans-serif; max-width: 600px; margin: 0 auto; background: #0d1117; color: white; padding: 40px; border-radius: 16px;">
        <h1 style="color: #ef4444; font-size: 24px;">🚨 Security Alert!</h1>
        <div style="background: rgba(239,68,68,0.1); border: 1px solid rgba(239,68,68,0.3); border-radius: 12px; padding: 20px; margin: 20px 0;">
          <p style="color: rgba(255,255,255,0.8); font-size: 14px; line-height: 1.6;">${message}</p>
        </div>
        <p style="color: rgba(255,255,255,0.3); font-size: 12px;">Cyber Agent — AI-powered Security Monitor</p>
      </div>
    `,
  });
  console.log("✅ Alert sent:", subject);
}

// AI Security Analysis
async function analyzeWithAI(data) {
  const res = await axios.post(
    "https://openrouter.ai/api/v1/chat/completions",
    {
      model: "stepfun/step-3.5-flash",
      messages: [
        {
          role: "system",
          content: "You are a cybersecurity expert AI. Analyze the given data for security threats, vulnerabilities, and suspicious activity. Be concise and actionable.",
        },
        {
          role: "user",
          content: `Analyze this for security threats: ${JSON.stringify(data)}`,
        },
      ],
    },
    {
      headers: {
        Authorization: `Bearer ${process.env.OPENROUTER_API_KEY}`,
        "Content-Type": "application/json",
      },
    }
  );
  return res.data.choices?.[0]?.message?.content ?? "No analysis available";
}

// Monitor websites for breaches
async function monitorWebsite(url) {
  try {
    const start = Date.now();
    const response = await axios.get(url, { timeout: 10000 });
    const responseTime = Date.now() - start;

    const data = {
      url,
      status: response.status,
      responseTime: `${responseTime}ms`,
      headers: response.headers,
      timestamp: new Date().toISOString(),
    };

    // Check suspicious headers
    const suspicious = [];
    if (!response.headers["x-frame-options"]) suspicious.push("Missing X-Frame-Options header");
    if (!response.headers["x-content-type-options"]) suspicious.push("Missing X-Content-Type-Options header");
    if (!response.headers["strict-transport-security"]) suspicious.push("Missing HSTS header");
    if (responseTime > 5000) suspicious.push(`Slow response: ${responseTime}ms`);

    if (suspicious.length > 0) {
      const analysis = await analyzeWithAI({ url, suspicious, headers: response.headers });
      await sendAlert(
        `Security Issues on ${url}`,
        `Found ${suspicious.length} issues:\n${suspicious.join("\n")}\n\nAI Analysis:\n${analysis}`
      );
    }

    return { url, status: "checked", issues: suspicious.length };
  } catch (error) {
    await sendAlert(
      `Website Down: ${url}`,
      `Cannot reach ${url}. Error: ${error.message}`
    );
    return { url, status: "error", error: error.message };
  }
}

// Check for data breaches via HaveIBeenPwned
async function checkEmailBreach(email) {
  try {
    const res = await axios.get(
      `https://haveibeenpwned.com/api/v3/breachedaccount/${email}`,
      {
        headers: {
          "hibp-api-key": "free-check",
          "User-Agent": "CyberAgent",
        },
      }
    );
    if (res.data && res.data.length > 0) {
      const breaches = res.data.map((b) => b.Name).join(", ");
      await sendAlert(
        `Email Breach Detected: ${email}`,
        `Your email was found in ${res.data.length} data breaches: ${breaches}`
      );
      return { email, breaches: res.data.length };
    }
    return { email, breaches: 0 };
  } catch (error) {
    return { email, status: "checked", breaches: 0 };
  }
}

// API Routes
app.get("/", (req, res) => {
  res.json({
    name: "Cyber Agent 🛡️",
    status: "running",
    version: "1.0.0",
    endpoints: {
      monitor: "POST /monitor",
      breach: "POST /breach",
      analyze: "POST /analyze",
      status: "GET /status",
    },
  });
});

app.get("/status", (req, res) => {
  res.json({
    status: "running",
    uptime: process.uptime(),
    timestamp: new Date().toISOString(),
  });
});

app.post("/monitor", async (req, res) => {
  const { url } = req.body;
  if (!url) return res.status(400).json({ error: "URL required" });
  const result = await monitorWebsite(url);
  res.json(result);
});

app.post("/breach", async (req, res) => {
  const { email } = req.body;
  if (!email) return res.status(400).json({ error: "Email required" });
  const result = await checkEmailBreach(email);
  res.json(result);
});

app.post("/analyze", async (req, res) => {
  const { data } = req.body;
  if (!data) return res.status(400).json({ error: "Data required" });
  const analysis = await analyzeWithAI(data);
  res.json({ analysis });
});

// Auto monitoring every hour
cron.schedule("0 * * * *", async () => {
  console.log("🔍 Running scheduled security scan...");
  const sites = ["https://codelens-ai-ochre.vercel.app"];
  for (const site of sites) {
    await monitorWebsite(site);
  }
});

// Start server
const PORT = process.env.PORT || 4000;
app.listen(PORT, () => {
  console.log(`🛡️ Cyber Agent running on port ${PORT}`);
  console.log(`📡 Monitoring started...`);
}); 
