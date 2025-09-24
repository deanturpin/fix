#!/usr/bin/env python3
"""
Generate sample FIX protocol messages for testing the Wireshark dissector.
Creates both text files and raw binary data that can be used with netcat or similar tools.
"""

import socket
import time
from datetime import datetime

# FIX field separator (SOH - Start of Header, ASCII 0x01)
SOH = '\x01'

def calculate_checksum(message):
    """Calculate FIX checksum (sum of all bytes mod 256)"""
    return str(sum(ord(c) for c in message) % 256).zfill(3)

def create_fix_message(msg_type, fields):
    """Create a FIX message with proper format"""

    # Standard header fields
    msg_fields = [
        "8=FIX.4.4",  # BeginString
        "35=" + msg_type,  # MsgType
        "49=SENDER",  # SenderCompID
        "56=TARGET",  # TargetCompID
        "34=1",  # MsgSeqNum
        "52=" + datetime.now().strftime("%Y%m%d-%H:%M:%S.%f")[:-3]  # SendingTime
    ]

    # Add custom fields
    msg_fields.extend(fields)

    # Calculate body length (everything after BeginString and BodyLength)
    body = SOH.join(msg_fields[1:])  # Exclude BeginString
    body_length = len(body) + len(SOH)  # Add SOH after body length field

    # Insert body length after BeginString
    msg_fields.insert(1, "9=" + str(body_length))

    # Join all fields
    message = SOH.join(msg_fields)

    # Add checksum
    checksum = calculate_checksum(message + SOH)
    message += SOH + "10=" + checksum + SOH

    return message

def generate_sample_messages():
    """Generate various FIX message types"""

    messages = []

    # 1. Logon message (MsgType=A)
    logon = create_fix_message("A", [
        "98=0",  # EncryptMethod
        "108=30",  # HeartBtInt
        "553=TESTUSER",  # Username
        "554=PASSWORD"  # Password
    ])
    messages.append(("Logon", logon))

    # 2. Heartbeat (MsgType=0)
    heartbeat = create_fix_message("0", [
        "112=TESTREQID123"  # TestReqID
    ])
    messages.append(("Heartbeat", heartbeat))

    # 3. New Order Single (MsgType=D)
    new_order = create_fix_message("D", [
        "11=ORDER123",  # ClOrdID
        "21=1",  # HandlInst
        "55=MSFT",  # Symbol
        "54=1",  # Side (Buy)
        "60=" + datetime.now().strftime("%Y%m%d-%H:%M:%S"),  # TransactTime
        "38=100",  # OrderQty
        "40=2",  # OrdType (Limit)
        "44=150.50"  # Price
    ])
    messages.append(("New Order Single", new_order))

    # 4. Execution Report (MsgType=8)
    exec_report = create_fix_message("8", [
        "37=EXEC123",  # OrderID
        "11=ORDER123",  # ClOrdID
        "17=EXEC456",  # ExecID
        "150=0",  # ExecType (New)
        "39=0",  # OrdStatus (New)
        "55=MSFT",  # Symbol
        "54=1",  # Side
        "151=100",  # LeavesQty
        "14=0",  # CumQty
        "6=0"  # AvgPx
    ])
    messages.append(("Execution Report", exec_report))

    # 5. Order Cancel Request (MsgType=F)
    cancel_request = create_fix_message("F", [
        "37=EXEC123",  # OrigOrderID
        "11=CANCEL123",  # ClOrdID
        "41=ORDER123",  # OrigClOrdID
        "55=MSFT",  # Symbol
        "54=1",  # Side
        "60=" + datetime.now().strftime("%Y%m%d-%H:%M:%S")  # TransactTime
    ])
    messages.append(("Order Cancel Request", cancel_request))

    return messages

def save_samples():
    """Save sample messages to files"""
    messages = generate_sample_messages()

    # Save human-readable format
    with open("fix_samples.txt", "w") as f:
        f.write("FIX Protocol Sample Messages\n")
        f.write("=" * 50 + "\n\n")

        for msg_type, message in messages:
            f.write(f"{msg_type}:\n")
            # Replace SOH with | for readability
            readable = message.replace(SOH, "|")
            f.write(f"{readable}\n\n")

            # Show field breakdown
            fields = message.split(SOH)
            f.write("Field breakdown:\n")
            for field in fields:
                if "=" in field:
                    tag, value = field.split("=", 1)
                    f.write(f"  Tag {tag}: {value}\n")
            f.write("\n" + "-" * 50 + "\n\n")

    # Save binary format for network testing
    with open("fix_samples.bin", "wb") as f:
        for _, message in messages:
            f.write(message.encode('latin1'))
            f.write(b'\n')  # Add newline between messages for clarity

    print(f"Generated {len(messages)} sample FIX messages:")
    print("- fix_samples.txt (human-readable)")
    print("- fix_samples.bin (binary format)")

def create_test_server():
    """Create a simple test server that sends FIX messages"""
    script = '''#!/usr/bin/env python3
"""
Simple FIX message server for testing Wireshark dissector.
Run this script and connect with: nc localhost 9878
"""

import socket
import time
import threading

def handle_client(conn, addr):
    print(f"Client connected from {addr}")

    # Read sample messages
    try:
        with open("fix_samples.bin", "rb") as f:
            messages = f.read().split(b'\\n')
            messages = [msg for msg in messages if msg]  # Remove empty

        for message in messages:
            print(f"Sending: {message[:50]}...")
            conn.send(message)
            time.sleep(2)  # Wait between messages

    except FileNotFoundError:
        print("fix_samples.bin not found - run generate_fix_samples.py first")
    except Exception as e:
        print(f"Error: {e}")
    finally:
        conn.close()
        print(f"Client {addr} disconnected")

def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('localhost', 9878))
    server.listen(5)

    print("FIX test server listening on localhost:9878")
    print("Connect with: nc localhost 9878")
    print("Capture with: tcpdump -i lo0 -w fix_test.pcap port 9878")

    try:
        while True:
            conn, addr = server.accept()
            client_thread = threading.Thread(target=handle_client, args=(conn, addr))
            client_thread.start()
    except KeyboardInterrupt:
        print("\\nShutting down server...")
    finally:
        server.close()

if __name__ == "__main__":
    main()
'''

    with open("fix_test_server.py", "w") as f:
        f.write(script)

    # Make executable
    import os
    os.chmod("fix_test_server.py", 0o755)

    print("Created fix_test_server.py - use this to generate live FIX traffic for testing")

if __name__ == "__main__":
    save_samples()
    create_test_server()