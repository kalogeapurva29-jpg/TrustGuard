# TrustGuard 🛡️
### AI-Powered Multilingual Scam Detection System

TrustGuard is an AI-powered multilingual scam detection application designed to identify suspicious messages received through SMS, WhatsApp, and email.

It analyzes message content, detects potential scam patterns, explains warning signs in simple language, and recommends safe next steps to help users avoid online fraud.

TrustGuard supports **English, Hindi, and Marathi**, making digital safety more accessible to multilingual users.

## 🚀 Key Features

- **Scam Detection:** Identifies suspicious messages using a rule-based detection engine.
- **AI-Powered Analysis:** Uses a local open-weight Mistral 7B model through Ollama to analyze messages and generate explanations.
- **Warning Explanations:** Highlights suspicious words, phrases, and patterns found in messages.
- **Multilingual Support:** Supports English, Hindi, and Marathi.
- **Safe Recommendations:** Suggests practical steps to avoid potential online scams.
- **Offline Fallback:** Rule-based detection continues to work even when the AI model is unavailable.
- **Privacy-Focused:** Messages are processed locally on the device and are not stored.

## ⚙️ How It Works

1. The user enters a suspicious SMS, WhatsApp message, or email.
2. The rule-based engine checks for known scam patterns.
3. The local Mistral 7B model, running through Ollama, analyzes the message and generates an explanation when available.
4. TrustGuard highlights potential warning signs.
5. The application suggests safe next steps to help the user protect themselves.

If the AI model is offline, the rule-based engine continues to provide detection results.

## 🧠 Technology Used

- **Programming Language:** Python (if applicable)
- **AI Model:** Mistral 7B
- **Local Model Runtime:** Ollama
- **Detection Approach:** Rule-Based Detection + AI Analysis
- **Languages Supported:** English, Hindi, Marathi

## 🔒 Privacy and Security

TrustGuard follows a privacy-focused approach:

- Messages remain on the user's device.
- Messages are not stored.
- AI analysis runs locally through Ollama.
- Rule-based detection works without requiring the AI model to be online.

## 🎯 Project Objective

The main objective of TrustGuard is to help users recognize suspicious digital messages, understand common scam warning signs, and take safer actions before responding to potentially fraudulent messages.

## 🌍 Supported Languages

- English
- Hindi
- Marathi

## ⚠️ Disclaimer

TrustGuard is an assistance tool for identifying potentially suspicious messages. Its results are not a guarantee that a message is safe or fraudulent. Users should independently verify suspicious communications before taking action.

## 👩‍💻 Project Status

Developed as an AI-powered multilingual scam detection project.

## 📄 License

MIT License (if an MIT license is included in this repository).