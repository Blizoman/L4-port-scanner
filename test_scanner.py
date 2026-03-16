import unittest
import subprocess
import socket
import threading
import time

BINARY_PATH = "./ipk-L4-scan"
INTERFACE = "lo" # Pre testovanie použijeme loopback
HOST = "localhost"

class TestL4Scanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Nájdeme voľné porty pre naše testovacie servery
        cls.tcp_open_port = cls.find_free_port(socket.SOCK_STREAM)
        cls.udp_open_port = cls.find_free_port(socket.SOCK_DGRAM)
        
        # Porty, na ktorých nič nebeží (closed)
        cls.tcp_closed_port = cls.find_free_port(socket.SOCK_STREAM)
        cls.udp_closed_port = cls.find_free_port(socket.SOCK_DGRAM)

        # Spustenie dummy TCP servera (simuluje OPEN TCP)
        cls.tcp_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cls.tcp_server.bind(('127.0.0.1', cls.tcp_open_port))
        cls.tcp_server.listen(1)
        
        # Spustenie dummy UDP servera (simuluje OPEN UDP - neodpovedá, takže to skener vyhodnotí ako open)
        cls.udp_server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cls.udp_server.bind(('127.0.0.1', cls.udp_open_port))

        # Dáme serverom chvíľu na štart
        time.sleep(0.5)

    @classmethod
    def tearDownClass(cls):
        cls.tcp_server.close()
        cls.udp_server.close()

    @staticmethod
    def find_free_port(sock_type):
        s = socket.socket(socket.AF_INET, sock_type)
        s.bind(('', 0))
        port = s.getsockname()[1]
        s.close()
        return port

    def run_scanner(self, args):
        """Pomocná funkcia na spustenie binárky a získanie výstupu."""
        cmd = [BINARY_PATH] + args
        try:
            result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5)
            return result.returncode, result.stdout.strip().split('\n')
        except subprocess.TimeoutExpired:
            self.fail(f"Program bežal príliš dlho a vypršal timeout: {' '.join(cmd)}")
        except FileNotFoundError:
            self.fail(f"Binárka {BINARY_PATH} sa nenašla. Skompiloval si projekt?")

    def assert_in_output(self, expected_line, output_lines):
        """Skontroluje, či sa očakávaný výstup nachádza v riadkoch (ignoruje poradie a 127.0.0.1 vs ::1)."""
        # localhost sa môže preložiť ako 127.0.0.1 alebo ::1
        expected_ipv4 = f"127.0.0.1 {expected_line}"
        expected_ipv6 = f"::1 {expected_line}"
        
        found = any(line == expected_ipv4 or line == expected_ipv6 for line in output_lines)
        self.assertTrue(found, f"Nenašiel sa '{expected_ipv4}' ani '{expected_ipv6}' vo výstupe:\n{output_lines}")

    # --- TESTY ---

    def test_help_argument(self):
        code, output = self.run_scanner(["-h"])
        self.assertEqual(code, 0, "Príznak -h musí končiť návratovým kódom 0.")
        
        code, output = self.run_scanner(["--help"])
        self.assertEqual(code, 0, "Príznak --help musí končiť návratovým kódom 0.")

    def test_interfaces_list(self):
        code, output = self.run_scanner(["-i"])
        self.assertEqual(code, 0, "Príznak -i (bez hodnoty) musí končiť návratovým kódom 0.")
        self.assertTrue(len(output) > 0, "Výpis interfacov je prázdny.")

    def test_tcp_open_port(self):
        code, output = self.run_scanner(["-i", INTERFACE, "-t", str(self.tcp_open_port), HOST])
        self.assert_in_output(f"{self.tcp_open_port} tcp open", output)

    def test_tcp_closed_port(self):
        # Na tomto porte nič nepočúva, OS vráti RST packet -> closed
        code, output = self.run_scanner(["-i", INTERFACE, "-t", str(self.tcp_closed_port), HOST])
        self.assert_in_output(f"{self.tcp_closed_port} tcp closed", output)

    def test_udp_open_port(self):
        # UDP open znamená, že nepríde odpoveď (timeout)
        code, output = self.run_scanner(["-i", INTERFACE, "-u", str(self.udp_open_port), HOST])
        self.assert_in_output(f"{self.udp_open_port} udp open", output)

    def test_udp_closed_port(self):
        # Na tomto porte nič nepočúva, OS vráti ICMP Port Unreachable -> closed
        code, output = self.run_scanner(["-i", INTERFACE, "-u", str(self.udp_closed_port), HOST])
        self.assert_in_output(f"{self.udp_closed_port} udp closed", output)

    def test_multiple_ports_comma(self):
        ports = f"{self.tcp_open_port},{self.tcp_closed_port}"
        code, output = self.run_scanner(["-i", INTERFACE, "-t", ports, HOST])
        self.assert_in_output(f"{self.tcp_open_port} tcp open", output)
        self.assert_in_output(f"{self.tcp_closed_port} tcp closed", output)

    def test_port_range(self):
        # Test range, napr. 20-22
        start_port = self.tcp_open_port
        end_port = self.tcp_open_port + 1 # end_port by mal byt closed
        ports = f"{start_port}-{end_port}"
        
        code, output = self.run_scanner(["-i", INTERFACE, "-t", ports, HOST])
        self.assert_in_output(f"{start_port} tcp open", output)
        self.assert_in_output(f"{end_port} tcp closed", output)

if __name__ == '__main__':
    unittest.main()