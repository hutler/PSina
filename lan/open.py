"""Launch a separate pilot browser after checking every service with the pilot CA."""
import argparse, base64, hashlib, ipaddress, json, os, shutil, socket, ssl, subprocess, tempfile
from pathlib import Path
def checked(ip, folder):
    data=json.loads((folder/'server.json').read_text(encoding='utf-8'))
    ip4=ipaddress.IPv4Address(ip)
    if not any(ip4 in ipaddress.ip_network(n) for n in ('10.0.0.0/8','192.168.0.0/16','172.16.0.0/12')) or data['ip']!=ip:
        raise ValueError('Private pilot IP mismatch')
    ca=ssl.create_default_context(cafile=str(folder/'ca.pem'))
    pin=data['spki']
    if len(base64.b64decode(pin,validate=True))!=32:
        raise ValueError('Invalid pilot key')
    for name,port in [('psina',8443),('tasks',8445),('smelter',8446),('shnir',8447),('lode',8448),('kb',8449)]:
        with socket.create_connection((ip,port),timeout=7) as connection:
            with ca.wrap_socket(connection,server_hostname=name+'.studio.test') as secured:
                if hashlib.sha256(secured.getpeercert(binary_form=True)).hexdigest()!=data['leaf']:
                    raise ValueError('Unexpected HTTPS certificate: '+name)
    return pin

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('ip')
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    folder=Path(__file__).parent
    pin=checked(args.ip,folder)
    print('Six HTTPS listeners, network address, CA and certificate names OK')
    if args.check:
        return
    candidates=[Path(os.getenv(d,'/nonexistent'))/n for d in ['PROGRAMFILES','PROGRAMFILES(X86)','LOCALAPPDATA']
        for n in ['Google/Chrome/Application/chrome.exe','Microsoft/Edge/Application/msedge.exe']]
    browser=next((str(p) for p in candidates if p.is_file()),None) if os.name=='nt' else shutil.which('google-chrome')
    if not browser:
        raise SystemExit('Install Chrome or Edge on the client')
    with tempfile.TemporaryDirectory(prefix='studio-pilot-',ignore_cleanup_errors=True) as state:
        print('Temporary browser folder:',state)
        subprocess.run([browser,'--user-data-dir='+state,'--no-first-run','--disable-sync','--incognito',
            '--no-proxy-server','--no-default-browser-check','--disable-background-networking',
            '--host-resolver-rules=MAP *.studio.test '+args.ip,
            '--ignore-certificate-errors-spki-list='+pin,'https://'+args.ip+':8450/'],check=True)

if __name__=='__main__':
    main()
