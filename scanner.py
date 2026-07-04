import socket

class Recon_tool:
    def __init__(self, IP):
        self.IP = IP
        self.banners={}
        self.open_ports=[]
        self.report = []
    
    def scan_ports(self, first_port, last_port):
        for port in range(first_port,last_port):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM )
            s.settimeout(0.5)
            try:
                
                if (s.connect_ex((self.IP, port))== 0):
                    self.open_ports.append(port)
                

            except:
                pass 
                
            finally:
                s.close()


    def grab_banner(self):
        for port in self.open_ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.settimeout(0.5)
                s.connect((self.IP, port))
                response = s.recv(1024)
                self.banners[port] = response.decode('utf-8', errors= 'ignore')

            except:
                pass

            finally:
                s.close()