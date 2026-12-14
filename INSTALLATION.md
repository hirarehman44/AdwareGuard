# AdwareGuard – Installation and Setup Guide

## 1. Project Overview

AdwareGuard is a web-based website security and adware-indicator investigation system developed using Python, Flask, and Playwright.

It analyzes website content and browser behavior to identify suspicious advertising-related activities, redirects, popups, and other potentially unwanted behaviors.

## 2. System Requirements

The following software and tools are required:

- Windows, Linux, or macOS
- Python 3.10 or compatible version supported by the project dependencies
- Visual Studio Code (recommended)
- Git (for downloading the project)
- Internet connection for installing dependencies and accessing websites
- Chromium browser installed through Playwright

**Note:** Use a Python version compatible with the packages specified in `requirements.txt`.

## 3. Download the Project

Clone the GitHub repository:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

Move into the project directory:

```bash
cd AdwareGuard
```

Alternatively, download the repository as a ZIP file from GitHub and extract it.

## 4. Create a Virtual Environment

Create a Python virtual environment:

```bash
python -m venv venv
```

Activate it on Windows:

```bash
venv\Scripts\activate
```

For Linux or macOS:

```bash
source venv/bin/activate
```

## 5. Install Required Dependencies

Install the project dependencies:

```bash
pip install -r requirements.txt
```

This installs the Python libraries required by AdwareGuard.

## 6. Install Playwright Chromium

AdwareGuard uses Playwright for browser-based website inspection.

Install the Chromium browser:

```bash
playwright install chromium
```

This downloads the browser required for automated website inspection.

## 7. Verify Browser Installation

Run the browser verification script:

```bash
python check_browser.py
```

Expected result:

```text
True
Chromium launched and executed JavaScript.
```

The exact output may vary depending on the verification script.

## 8. Configure Environment Variables

If optional API integrations are used, configure the required API keys using the provided `.env.example` file.

1. Create a copy named `.env`.
2. Add your own API credentials where required.
3. Keep `.env` private.

**Important:** Never upload real API keys, passwords, or secret credentials to GitHub.

If external API integrations are not being used, follow the project's default configuration.

## 9. Run the Application

Start the Flask application:

```bash
python app.py
```

After the application starts, open your web browser and visit:

```text
http://127.0.0.1:5000
```

The AdwareGuard web interface should appear.

## 10. Run Automated Tests

To execute the project's automated tests, run:

```bash
python -m pytest -q tests
```

The tests check different parts of the application, including its detection, analysis, and supporting functionality.

The number of passing tests may vary if the project is modified.

## 11. Main Features

AdwareGuard includes the following features:

- Website HTML analysis
- Real Chromium browser inspection through Playwright
- Detection of suspicious redirects and popups
- Website behavior monitoring
- Evidence timeline
- Threat radar visualization
- Simulation Lab
- Scan history
- PDF report generation
- Optional VirusTotal and Google Safe Browsing integrations

The availability of optional integrations depends on their configuration.

## 12. Troubleshooting

### Python is not recognized

Install Python and ensure that it is added to the system PATH.

### Dependencies are not installed

Activate the virtual environment and run:

```bash
pip install -r requirements.txt
```

### Chromium is not found

Run:

```bash
playwright install chromium
```

### Application does not start

Check that the virtual environment is activated and all dependencies are installed. Also check the terminal for error messages.

### Port 5000 is already in use

Close the other application using port 5000 or configure AdwareGuard to use another available port, if supported by the project.

## 13. Security and Usage Notes

- Use AdwareGuard for educational and defensive website security analysis.
- Only scan websites you are authorized to inspect.
- Do not publish private API keys or credentials.
- Some website behaviors may not be detected during a limited observation period.
- Detection results are indicators and should not automatically be treated as proof that a website is malicious.

## 14. Conclusion

This guide explains how to install, configure, run, and test AdwareGuard. Following these steps allows users and evaluators to set up the project and explore its website security analysis features.