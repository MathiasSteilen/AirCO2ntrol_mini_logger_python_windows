import hid
import time
import csv
from datetime import datetime
import os
import sys


def decrypt(key, data):
    """
    Decrypt data from the TFA AirCO2ntrol Mini device.
    Based on reverse engineering by Henryk Plötz.
    """
    cstate = [0x48, 0x74, 0x65, 0x6D, 0x70, 0x39, 0x39, 0x65]
    shuffle = [2, 4, 0, 7, 1, 6, 5, 3]

    # Phase 1: Unshuffle
    phase1 = [0] * 8
    for i, o in enumerate(shuffle):
        phase1[o] = data[i]

    # Phase 2: XOR with key
    phase2 = [0] * 8
    for i in range(8):
        phase2[i] = phase1[i] ^ key[i]

    # Phase 3: Bit rotation
    phase3 = [0] * 8
    for i in range(8):
        phase3[i] = ((phase2[i] >> 3) | (phase2[(i - 1 + 8) % 8] << 5)) & 0xFF

    # Phase 4: Combine with cstate
    ctmp = [0] * 8
    for i in range(8):
        ctmp[i] = ((cstate[i] >> 4) | (cstate[i] << 4)) & 0xFF

    # Phase 5: Subtract
    out = [0] * 8
    for i in range(8):
        out[i] = (0x100 + phase3[i] - ctmp[i]) & 0xFF

    return out


def validate_checksum(data):
    """Validate the checksum of decrypted data."""
    return data[4] == 0x0D and (sum(data[:3]) & 0xFF) == data[3]


def parse_value(decrypted):
    """Parse operation code and value from decrypted data."""
    op = decrypted[0]
    val = (decrypted[1] << 8) | decrypted[2]
    return op, val


def format_values(values):
    """Format sensor values for display and logging."""
    result = {}

    # CO2 concentration in ppm
    if 0x50 in values:
        result["CO2"] = values[0x50]

    # Temperature in Celsius
    if 0x42 in values:
        result["Temperature"] = round(values[0x42] / 16.0 - 273.15, 2)

    return result


def init_csv(filename):
    """Initialize CSV file with headers if it doesn't exist."""
    file_exists = os.path.isfile(filename)

    if not file_exists:
        with open(filename, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Timestamp", "CO2_ppm", "Temperature_C"])
        print(f"Created new log file: {filename}")
    else:
        print(f"Appending to existing log file: {filename}")


def append_to_csv(filename, timestamp, sensor_data):
    """Append a row to the CSV file."""
    with open(filename, "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            [timestamp, sensor_data.get("CO2", ""), sensor_data.get("Temperature", "")]
        )


def main():
    # Device identifiers
    VENDOR_ID = 0x04D9
    PRODUCT_ID = 0xA052

    # Encryption key (random key for this device model)
    KEY = [0xC4, 0xC6, 0xC0, 0x92, 0x40, 0x23, 0xDC, 0x96]

    # Create logs directory if it doesn't exist
    log_dir = "logs"
    if not os.path.exists(log_dir):
        os.makedirs(log_dir)

    # Generate filename with current date
    log_filename = os.path.join(
        log_dir, f"airco2ntrol_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    )

    # Initialize CSV file
    init_csv(log_filename)

    print("Searching for TFA AirCO2ntrol Mini device...")

    # Find the device
    devices = hid.enumerate(VENDOR_ID, PRODUCT_ID)
    if not devices:
        print(
            f"ERROR: No device found with VID={hex(VENDOR_ID)}, PID={hex(PRODUCT_ID)}"
        )
        print("\nAvailable HID devices:")
        for d in hid.enumerate():
            print(
                f"  VID: {hex(d['vendor_id'])}, PID: {hex(d['product_id'])}, Product: {d['product_string']}"
            )
        sys.exit(1)

    device_path = devices[0]["path"]
    print(f"Found device at: {device_path}")

    # Open the device
    device = hid.device()
    try:
        device.open_path(device_path)
        print("Device opened successfully")

        # Send feature report (required on Windows)
        result = device.send_feature_report([0x00] + KEY)
        print(f"Feature report sent: {result}")

        # Set non-blocking mode
        device.set_nonblocking(True)

        # Storage for sensor values
        values = {}
        last_log_time = 0
        LOG_INTERVAL = 5  # Log every 5 seconds

        print(f"\nLogging data to: {log_filename}")
        print("Press Ctrl+C to stop\n")
        print("-" * 60)

        while True:
            data = device.read(64)

            if data:
                # Try to decrypt
                decrypted = None

                # Check if data is already decrypted (checksum valid)
                if (
                    len(data) >= 8
                    and data[4] == 0x0D
                    and (sum(data[:3]) & 0xFF) == data[3]
                ):
                    decrypted = data[:8]
                else:
                    # Decrypt the data
                    decrypted = decrypt(KEY, data[:8])

                # Validate checksum
                if validate_checksum(decrypted):
                    op, val = parse_value(decrypted)
                    values[op] = val

                    # Format and display current values
                    current_values = format_values(values)

                    if current_values:
                        # Display current readings
                        display_str = (
                            f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | "
                        )
                        if "CO2" in current_values:
                            display_str += f"CO2: {current_values['CO2']:4d} ppm | "
                        if "Temperature" in current_values:
                            display_str += (
                                f"Temp: {current_values['Temperature']:5.2f}°C"
                            )

                        print(display_str)

                        # Log to CSV at specified interval
                        current_time = time.time()
                        if current_time - last_log_time >= LOG_INTERVAL:
                            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                            append_to_csv(log_filename, timestamp, current_values)
                            last_log_time = current_time
                            print(f"  → Logged to CSV")
                else:
                    print(f"Checksum error in data: {data[:8]}")

            time.sleep(0.5)

    except KeyboardInterrupt:
        print("\n\nStopping data collection...")
        print(f"Data saved to: {log_filename}")
    except Exception as e:
        print(f"Error: {e}")
        import traceback

        traceback.print_exc()
    finally:
        device.close()
        print("Device closed")


if __name__ == "__main__":
    main()
