INVITE sip:callee@${leg:A.remote-hostport} SIP/2.0
Via: SIP/2.0/UDP ${leg:A.local-hostport};branch=${step:a4.via-branch}
Max-Forwards: 70
From: <sip:${num:caller:private}@pivot.invalid>;tag=${leg:A.local-tag}
To: <sip:callee@pivot.invalid>
Call-ID: ${leg:A.call-id}
CSeq: ${leg:A.cseq.next} INVITE
Contact: <sip:caller@${leg:A.local-hostport}>
Authorization: Digest username="alice", realm="sip", nonce="n1", uri="sip:callee@pivot.invalid", response="00000000000000000000000000000000"
Content-Type: application/sdp
Content-Length: ${step:a4.body-length}

v=0
o=uac1 1 2 IN IP4 0.0.0.0
s=-
c=IN IP4 127.0.0.1
t=0 0
m=audio 30000 RTP/AVP 0
a=rtpmap:0 PCMU/8000
a=sendrecv
