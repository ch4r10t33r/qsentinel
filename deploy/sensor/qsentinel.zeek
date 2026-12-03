# Zeek policy for the qsentinel passive sensor: handshake metadata only.
# Writes ssl.log, ssh.log and x509.log as JSON. Every other log stream is switched off,
# so no payload, URLs, DNS names or connection records are kept, and client addresses
# are left out of the logs that remain. (Zeek also writes packet_filter.log at start-up;
# it holds only the capture filter expression.)

@load base/protocols/ssl
@load base/protocols/ssh
@load base/files/x509

redef LogAscii::use_json = T;

# Mirror ports and container interfaces often deliver packets with offloaded checksums.
redef ignore_checksums = T;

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
