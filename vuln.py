
import requests

class VulnScanner:
    def __init__(self,target_url):
        self.target_url = target_url
        self.session = requests.Session()
        self.findings = []

    def sensitive_files(self, files):
        for file in files:
            url = self.target_url + "/" + file
            try:
                connection = self.session.get(url)
                if (connection.status_code == 200):
                    self.findings.append(f"file found: {file}")
            except:
                pass

    
    def check_xss(self, payloads):
        for payload in payloads:
            try:
                url = self.target_url + "?id=" + payload
                connection = self.session.get(url)
                if(payload in connection.text.lower()):
                    self.findings.append(f"XSS vulnerability found with payload: {payload}")

            except:
                pass
            

    def check_sqli(self, payloads):
        errors = ["you have an error in your sql syntax", "warning: mysql", "unclosed quotation mark"]
        for payload in payloads:
            try:
                url = self.target_url + "?id=" + payload
                connection = self.session.get(url)
                for error in errors:
                    if error in connection.text.lower():
                        self.findings.append(f"SQLi vulnerability found with payload: {payload}")
                        break
            
            except:
                pass