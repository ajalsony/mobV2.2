import subprocess
import re
from typing import List, Dict

class ADBHandler:
    def __init__(self):
        self.adb_path='adb'
        self.check_adb ()
        self.current_device = None

    def check_adb(self)->bool:
        try:
            result=subprocess.run([self.adb_path,'version'],
            capture_output=True,
            text=True,
            timeout=10)
            return result.returncode==0

        except (FileNotFoundError, subprocess.TimeoutExpired):
            raise RuntimeError(
                "ADB not found. Please install Android Platform Tools.\n"
                "Download: https://developer.android.com/studio/releases/platform-tools"
            )
    
    def get_devices(self)->List[dict[str,str]]:
        try:
            result=subprocess.run([self.adb_path,'devices','-l'],
            capture_output=True,
            text=True,
            timeout=10)
            
            devices = []
            lines = result.stdout.strip().splitlines()[1:]

            for line in lines:
                if not line.strip():
                    continue

                parts = line.split()
                device_id = parts[0]
                status = parts[1]

                model_match = re.search(r"model:(\S+)", line)
                model = model_match.group(1) if model_match else "Unknown"

                devices.append({
                    "id": device_id,
                    "status": status,
                    "model": model.replace("_", " ")
                })

            return devices

        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            raise RuntimeError("Failed to get devices.")

    def select_device(self,device_id:str)->None:
        self.current_device=device_id

    def run_command(self,command:List[str],timeout:int=30):
        if not self.current_device:
            raise ValueError("No device selected.")
        
        try:
            full_cmd=[self.adb_path,'-s',self.current_device]+command
            result=subprocess.run(full_cmd,
            capture_output=True,
            text=True,
            timeout=timeout)
            return result.stdout.strip(),result.stderr.strip(),result.returncode

        except (subprocess.CalledProcessError,subprocess.TimeoutExpired):
            raise RuntimeError("Failed to run command.")

     
    def get_device_info(self)->dict[str:str]:     
        if not self.current_device:
            raise ValueError("No device selected.")
        
        info = {
            'device_id': self.current_device,
            'manufacturer': self._get_prop('ro.product.manufacturer'),
            'model': self._get_prop('ro.product.model'),
            'android_version': self._get_prop('ro.build.version.release'),
            'sdk_version': self._get_prop('ro.build.version.sdk'),
            'build_id': self._get_prop('ro.build.display.id'),
        }
        
        return info
    
    def _get_prop(self, prop_name: str) -> str:
        stdout, _, code = self.run_command(['shell', 'getprop', prop_name])
        return stdout if code == 0 else "Unknown"

    def list_files(self, path: str = '/sdcard') -> List[str]:
        stdout, stderr, returncode = self.run_command(['shell', 'ls', path])
        
        if returncode != 0:
            raise RuntimeError(f"Cannot list directory {path}: {stderr}")
        
        files = [f.strip() for f in stdout.split('\n') if f.strip()]
        return files
    
    def pull_file(self, remote_path: str, local_path: str) -> bool:
        stdout, stderr, returncode = self.run_command(
            ['pull', remote_path, local_path],
            timeout=300  
        )
        
        if returncode != 0:
            raise RuntimeError(f"Failed to pull file: {stderr}")
        
        return True
    
    def file_exists(self, path: str) -> bool:
        stdout, _, returncode = self.run_command(['shell', f'test -e {path} && echo EXISTS'])
        return 'EXISTS' in stdout
    
    def get_file_size(self, path: str) -> int:
        stdout, _, returncode = self.run_command(['shell', 'stat', '-c', '%s', path])
        if returncode == 0:
            try:
                return int(stdout.strip())
            except ValueError:
                return 0
        return 0
    
    def is_rooted(self) -> bool:

        # Check if adbd is already running as root
        stdout, _, code = self.run_command(['shell', 'id'])
        if code == 0 and 'uid=0' in stdout:
            return True
            
        # Check if we can use su
        stdout, _, returncode = self.run_command(['shell', 'su', '-c', 'id'])
        return returncode == 0 and 'uid=0' in stdout
    
    def switch_to_root(self) -> bool:
        """Attempt to restart adbd as root"""
        if self.is_rooted():
            return True
            
        subprocess.run([self.adb_path, '-s', self.current_device, 'root'], 
                      capture_output=True, timeout=10)
        
        # Give it a moment to restart
        import time
        time.sleep(2)
        
        # Reconnect logic might be needed if it disconnects, but usually 'root' creates a new connection automatically
        # or we just wait.
        
        return self.is_rooted()
    
    def restart_adb_server(self):

        try:
            subprocess.run(['adb', 'kill-server'], timeout=10)
            subprocess.run(['adb', 'start-server'], timeout=10)
        except Exception as e:
            raise RuntimeError(f"Failed to restart ADB server: {str(e)}")
        
if __name__ == "__main__":
    try:
        adb = ADBHandler()
      
        devices=adb.get_devices()
        print("Available devices:")
        for device in devices:
            print(f"Device ID: {device['id']}, Status: {device['status']}, Model: {device['model']}")

        if devices:

            device_id = devices[0]['id']
            adb.select_device(device_id)
            print(f"\n✓ Selected device: {device_id}")
            
            info = adb.get_device_info()
            print("\nDevice Information:")
            for key, value in info.items():
                print(f"  {key}: {value}")
            
            is_rooted = adb.is_rooted()
            print(f"\n  Rooted: {'Yes' if is_rooted else 'No'}")
            
            print("\nFiles in /sdcard:")
            try:
                files = adb.list_files('/sdcard')
                for f in files[:10]:  
                    print(f"  - {f}")
                if len(files) > 10:
                    print(f"  ... and {len(files) - 10} more")
            except Exception as e:
                print(f"  Error: {e}")
        else:
            print("\nNo devices connected.")
            print("Make sure:")
            print("  1. Device is connected via USB")
            print("  2. USB debugging is enabled")
            print("  3. Device is authorized")

    except Exception as e:
        print(f"Error: {str(e)}")