#include "WirelessConnection.h"

#include <WinSock2.h>
#include <cpprest/json.h>
#include <cerrno>

#define odslog(msg) { std::stringstream ss; ss << msg << std::endl; OutputDebugStringA(ss.str().c_str()); }

#include "ServerError.hpp"

#if SIZE_MAX == UINT_MAX
typedef int ssize_t;        /* common 32 bit case */
#elif SIZE_MAX == ULONG_MAX
typedef long ssize_t;       /* linux 64 bits */
#elif SIZE_MAX == ULLONG_MAX
typedef long long ssize_t;  /* windows 64 bits */
#elif SIZE_MAX == USHRT_MAX
typedef short ssize_t;      /* is this even possible? */
#else
#error platform has exotic SIZE_MAX
#endif

WirelessConnection::WirelessConnection(int socket) : _socket(socket)
{
}

WirelessConnection::~WirelessConnection()
{
}

void WirelessConnection::Disconnect()
{
	if (this->socket() == 0)
	{
		return;
	}

	closesocket(this->socket());
	_socket = 0;
}

pplx::task<void> WirelessConnection::SendData(std::vector<unsigned char>& data)
{
	return pplx::create_task([this, data]() {
		// No log line per message: AltServer sends AltStore a progress update for every file it writes to
		// the phone, and the five lines for each flooded the journal during an install.
		// Before, the loop always stopped after the first send() and sent from the start of the buffer, so
		// a partial send lost the rest; a failed send() (-1) was counted as sent bytes.
		size_t totalSentBytes = 0;

		while (totalSentBytes < data.size())
		{
			int socket = this->socket();
			ssize_t sentBytes = send(socket, (const char*)data.data() + totalSentBytes, data.size() - totalSentBytes, 0);
			if (sentBytes < 0)
			{
				if (errno == EINTR)
				{
					continue;
				}
				if (errno == EAGAIN || errno == EWOULDBLOCK)
				{
					fd_set output_set;
					FD_ZERO(&output_set);
					FD_SET(socket, &output_set);
					struct timeval tv;
					tv.tv_sec = 1;
					tv.tv_usec = 0;
					select(socket + 1, NULL, &output_set, NULL, &tv);
					continue;
				}
				odslog("Send failed: error " << errno << " after " << totalSentBytes << " of " << data.size() << " bytes");
				throw ServerError(ServerErrorCode::LostConnection);
			}
			totalSentBytes += (size_t)sentBytes;
		}
		});
}

pplx::task<std::vector<unsigned char>> WirelessConnection::ReceiveData(int size)
{
	return pplx::create_task([this, size]() {
		std::vector<unsigned char> data;
		if (size <= 0)
		{
			return data;
		}
		data.reserve(size);

		char buffer[4096];

		fd_set          input_set;
		fd_set          copy_set;

		// A line for every 4 KB flooded the journal: about 63,000 lines for a 126 MB app, and journald
		// dropped most of them, together with the real errors. Log large transfers in 10 % steps only;
		// the caller already logs the size of every receive.
		const size_t total = (size_t)size;
		const size_t progressStep = total >= (1 << 20) ? total / 10 : 0;
		size_t nextProgress = progressStep;

		while (true)
		{
			struct timeval tv;
			tv.tv_sec = 1; /* 1 second timeout */
			tv.tv_usec = 0; /* no microseconds. */

			int socket = this->socket();

			/* Selection */
			FD_ZERO(&input_set);   /* Empty the FD Set */
			FD_SET(socket, &input_set);  /* Listen to the input descriptor */

			FD_ZERO(&copy_set);   /* Empty the FD Set */
			FD_SET(socket, &copy_set);  /* Listen to the input descriptor */

			int result = select(socket + 1, &input_set, &copy_set, NULL, &tv);

			if (result == 0)
			{
				continue;
			}
			else if (result == -1)
			{
				if (errno == EINTR)
				{
					continue;
				}
				odslog("Receive failed: select() error " << errno << " on socket " << socket);
				throw ServerError(ServerErrorCode::LostConnection);
			}
			else
			{
				ssize_t readBytes = recv(socket, buffer, min((ssize_t)4096, (ssize_t)(total - data.size())), 0);
				if (readBytes < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
				{
					continue;
				}
				if (readBytes <= 0)
				{
					// 0: the other side closed the connection; -1: an error. Before, the loop tried again
					// at once, for ever, and wrote a log line each time.
					odslog("Receive failed: connection closed after " << data.size() << " of " << total << " bytes");
					throw ServerError(ServerErrorCode::LostConnection);
				}
				data.insert(data.end(), buffer, buffer + readBytes);

				if (progressStep > 0 && (data.size() >= nextProgress || data.size() >= total))
				{
					odslog("Received bytes: " << data.size() << " (of " << total << ")");
					while (nextProgress <= data.size())
					{
						nextProgress += progressStep;
					}
				}

				if (data.size() >= total)
				{
					break;
				}
			}
		}

		return data;
	});
}

int WirelessConnection::socket() const
{
	return _socket;
}