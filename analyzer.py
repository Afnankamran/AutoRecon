
import re
import base64
import hashlib
magic_bytes = {
    "FFD8FF": "JPEG Image",
    "89504E47": "PNG Image",
    "4D5A": "Windows EXE",
    "504B0304": "ZIP Archive",
    "25504446": "PDF Document",
    "7F454C46": "Linux ELF Executable",
    "CAFEBABE": "Java Class File"
}

suspicious_strings = [
    # system commands
    "cmd.exe", "powershell", "bash", "/bin/sh",
    # network activity
    "wget", "curl", "nc ", "netcat",
    # file system
    "/etc/passwd", "/etc/shadow", "shadow",
    # registry
    "HKEY_LOCAL_MACHINE", "regedit",
    # encoding/obfuscation
    "base64", "eval", "exec",
    # malware indicators
    "shellcode", "payload", "exploit",
    "reverse_shell", "backdoor",
    # credentials
    "password", "passwd", "credentials"
]

class FileAnalyzer:
    def __init__(self, filename):
        self.findings=[]
        self.filename=filename
        
    def get_file_type(self):
        with open(self.filename, "rb") as file:
            file_content = file.read()

        for key, value in magic_bytes.items():
            if file_content.startswith(bytes.fromhex(key)):

                self.findings.append(f"file type: {value}")
    

    def check_suspicious(self):
        with open(self.filename, "rb") as file:
            file_content = file.read().decode("utf-8", errors = "ignore")

        for suspicious in suspicious_strings:
            if suspicious in file_content:
                self.findings.append(f"suspicious string found: {suspicious}")


    def check_base64(self):
        with open(self.filename, "rb") as file:
            file_content = file.read().decode("utf-8", errors= "ignore")

            outputs=re.findall(r"[A-Za-z0-9+/]{4,}={0,2}", file_content)
            for output in outputs:
                try:
                    decode_output= base64.b64decode(output)
                    self.findings.append(f"base64 encodings:{decode_output}")

                except:
                    pass


    def get_hash(self):
        with open(self.filename, "rb") as file:
            file_content = file.read()
            hash = hashlib.sha256(file_content).hexdigest()
            self.findings.append(f"SHA256: {hash}")
