# Zeek policy for the qsentinel passive sensor: handshake metadata only.
# Writes ssl.log, ssh.log and x509.log as JSON. Every other log stream is switched off, so no
# payloads, HTTP, DNS or conn.log records are kept, and the client's address and port are left
# out of ssl.log and ssh.log. What remains is still per connection: each ssl.log and ssh.log row
# has a timestamp, the server's address and port, and, in ssl.log, the SNI host name. x509.log
# holds every certificate seen, including client certificates under mutual TLS, which can name
# people. (Zeek also writes packet_filter.log at start-up; it holds only the capture filter.)

@load base/protocols/ssl
@load base/protocols/ssh
@load base/files/x509

redef LogAscii::use_json = T;

# Mirror ports and container interfaces often deliver packets with offloaded checksums.
redef ignore_checksums = T;

# Close each log every hour and rename it ssl.<opened>.log (and so on), so the sensor can run
# permanently: the expire service in docker-compose.yml deletes renamed files past the retention
# period, and the zeek_logs collector reads the renamed files alongside the open ones.
redef Log::default_rotation_interval = 1 hr;

event zeek_init() &priority=-10
	{
	# Copy the ids first: disabling a stream while iterating the table is not safe.
	local others: set[Log::ID] = set();
	for ( id in Log::active_streams )
		if ( id != SSL::LOG && id != SSH::LOG && id != X509::LOG )
			add others[id];
	for ( id in others )
		Log::disable_stream(id);

	for ( id in set(SSL::LOG, SSH::LOG) )
		{
		local f = Log::get_filter(id, "default");
		f$exclude = set("id.orig_h", "id.orig_p");
		Log::add_filter(id, f);
		}
	}
