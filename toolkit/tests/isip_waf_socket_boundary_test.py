#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/isip_waf_socket_boundary_test.py
#
# purpose: Rehearse local Unix-domain socket access boundaries without root.
#
# revision history:
# 2026-11-06 (NE): initial isolated socket boundary rehearsal.
#
# Import standard-library utilities.
import json
# Import filesystem and process functions.
import os
# Import Linux socket support.
import socket
# Import binary credential unpacking.
import struct
# Import temporary-directory management.
import tempfile
# Import server threading support.
import threading
# Import HTTP server primitives.
import socketserver
# Import process exit support.
import sys

# Specify the Linux peer-credential socket option.
SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)

# Define a local socket server handling one HTTP request per connection.
class BoundaryServer(socketserver.UnixStreamServer):
    # Allow socket reuse during repeated tests.
    allow_reuse_address = True

# Define a handler that distinguishes trusted peer identity from headers.
class BoundaryHandler(socketserver.BaseRequestHandler):
    # Process a single HTTP request.
    def handle(self):
        # Receive the request with a fixed size ceiling.
        data = self.request.recv(8192)
        # Reject empty requests.
        if not data:
            # Return without responding.
            return
        # Read the kernel-supplied process credentials on Linux.
        raw_peer = self.request.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, 12)
        # Decode process, user, and group identifiers.
        pid, uid, gid = struct.unpack("3i", raw_peer)
        # Decode the HTTP text without permitting malformed text to crash.
        request = data.decode("iso-8859-1", "replace")
        # Find an untrusted forwarded address, if supplied.
        forwarded = ""
        # Check each request header.
        for line in request.split("\r\n"):
            # Match the incoming forwarded address case-insensitively.
            if line.lower().startswith("x-forwarded-for:"):
                # Record the caller's claim without treating it as identity.
                forwarded = line.split(":", 1)[1].strip()
        # Construct an explicit audit record.
        result = {"kernel_uid": uid, "kernel_gid": gid,
                  "claimed_x_forwarded_for": forwarded,
                  "trusted_identity_source": "SO_PEERCRED"}
        # Encode the response payload.
        payload = json.dumps(result, sort_keys=True).encode("utf-8")
        # Send a complete response.
        response = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + b"Content-Length: " + str(len(payload)).encode("ascii")
                    + b"\r\nConnection: close\r\n\r\n" + payload)
        # Return the response to the client.
        self.request.sendall(response)

# Define the client-side connection test.
def probe(path, forged_address):
    # Create a Unix-domain client socket.
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    # Always release its resources.
    try:
        # Connect to the private local socket.
        client.connect(path)
        # Construct a request with deliberately forged forwarding metadata.
        request = ("GET /boundary HTTP/1.1\r\nHost: test.invalid\r\n"
                   "X-Forwarded-For: " + forged_address + "\r\n"
                   "Connection: close\r\n\r\n")
        # Submit the request.
        client.sendall(request.encode("ascii"))
        # Collect the HTTP response.
        chunks = []
        # Continue until the server closes the connection.
        while True:
            # Receive the next response fragment.
            part = client.recv(8192)
            # Stop after EOF.
            if not part:
                # Exit the read loop.
                break
            # Preserve this response fragment.
            chunks.append(part)
        # Join the response fragments.
        response = b"".join(chunks)
        # Decode the JSON response after the header separator.
        return json.loads(response.split(b"\r\n\r\n", 1)[1].decode("utf-8"))
    # Close the socket even after an error.
    finally:
        # Release the client socket.
        client.close()

# Execute the sandboxed boundary rehearsal.
def main():
    # Ensure Linux peer credentials are available.
    if not sys.platform.startswith("linux"):
        # Report the platform limitation.
        print("[BLOCKED] Linux is required for SO_PEERCRED")
        # Return a distinct unsupported-platform status.
        return 2
    # Make a disposable private directory.
    with tempfile.TemporaryDirectory(prefix="isip_waf_boundary_") as directory:
        # Restrict pathname traversal to this user.
        os.chmod(directory, 0o700)
        # Define the socket filename inside the private directory.
        path = os.path.join(directory, "anubis_rehearsal.sock")
        # Create the isolated test listener.
        server = BoundaryServer(path, BoundaryHandler)
        # Ensure the server releases its socket and thread.
        try:
            # Set an explicit owner-only socket mode.
            os.chmod(path, 0o600)
            # Start handling requests on a daemon thread.
            thread = threading.Thread(target=server.serve_forever)
            # Allow interpreter exit if an unexpected exception occurs.
            thread.daemon = True
            # Start the disposable server.
            thread.start()
            # Test same-user access and incoming header spoofing.
            result = probe(path, "203.0.113.77")
            # Confirm kernel identity does not come from the forged header.
            if result["kernel_uid"] != os.getuid() or result["trusted_identity_source"] != "SO_PEERCRED":
                # Report an unexpected identity result.
                print("[FAIL] Unexpected kernel credential result")
                # Return failure.
                return 1
            # Confirm the server received the untrusted claim.
            if result["claimed_x_forwarded_for"] != "203.0.113.77":
                # Report missing test evidence.
                print("[FAIL] Forged header did not reach test service")
                # Return failure.
                return 1
            # Report the true credential distinction.
            print("[PASS] Kernel peer UID retained despite forged X-Forwarded-For")
            # Explain that the current account can directly access its socket.
            print("[EXPOSURE] Socket owner can access the backend directly")
            # Skip DAC permission enforcement when executed as root.
            if os.geteuid() == 0:
                # Report why privileged tests cannot prove denial.
                print("[BLOCKED] Root bypasses ordinary file mode checks; rerun as non-root")
                # Report other remaining integration requirements.
                print("[BLOCKED] Real service-account, Apache, SELinux, and 15-domain integration untested")
                # Return a successful partial experiment.
                return 0
            # Remove all access permissions for the socket.
            os.chmod(path, 0o000)
            # Assume the restricted attempt has not been denied yet.
            denied = False
            # Attempt access without the socket write permission.
            try:
                # Try to access the restricted test socket.
                probe(path, "203.0.113.77")
            # Handle the expected operating-system denial.
            except PermissionError:
                # Record the permission denial.
                denied = True
            # Restore a safe socket mode before cleanup.
            finally:
                # Restore owner-only access permissions.
                os.chmod(path, 0o600)
            # Require an actual kernel permission denial.
            if not denied:
                # Report the failure, likely due to elevated privileges.
                print("[FAIL] Mode 000 did not prevent connection")
                # Return failure.
                return 1
            # Confirm the restricted permission test passed.
            print("[PASS] Socket mode 000 denied local connection")
            # Report the explicit limitations of the rehearsal.
            print("[BLOCKED] Separate-service-account enforcement untested")
            # Report the untested production services.
            print("[BLOCKED] Real Nginx, Anubis, Apache, SELinux and Fail2Ban untested")
            # Report the remaining Apache bypass concern.
            print("[BLOCKED] Apache TCP backend isolation and 15-domain routing untested")
            # Confirm completion without presenting the boundary as secured.
            print("[PASS] Isolated Unix-socket rehearsal completed")
            # Return successful experiment execution.
            return 0
        # Stop and close the server cleanly.
        finally:
            # Request server shutdown.
            server.shutdown()
            # Close and unlink the listening socket.
            server.server_close()
            # Wait for the serving thread, if it started.
            if "thread" in locals():
                # Finish the server thread.
                thread.join(timeout=3)

# Run when invoked as a script.
if __name__ == "__main__":
    # Exit using the rehearsal result.
    sys.exit(main())

# end of file
