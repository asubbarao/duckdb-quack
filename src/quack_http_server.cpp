#include "duckdb/common/serializer/memory_stream.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"

#include "quack_server.hpp"
#include "quack_message.hpp"
#include "quack_uri.hpp"

#include "httplib.hpp"

namespace duckdb {

void HttpQuackServer::StopAccepting() {
	// Closes the listening socket only. Idempotent. Safe to call from a
	// request-handler thread.
	lock_guard<mutex> guard(state_lock);
	if (server_state == QuackServerState::RUNNING) {
		// server is running - stop it and decommission
		server->wait_until_ready();
		server->stop();
		server->decommission();
	}
	// close the server
	server_state = QuackServerState::CLOSED;
}

void HttpQuackServer::Close() {
	// Stops accepting new connections AND joins the listener threads (NOT the
	// httplib worker pool). Must not be called from a worker thread — the
	// listener's exit path inside httplib joins all workers, so a worker
	// joining the listener would deadlock through that chain.
	StopAccepting();
	for (auto &thread : listen_threads) {
		if (thread.joinable()) {
			thread.join();
		}
	}
}

HttpQuackServer::~HttpQuackServer() {
	try {
		HttpQuackServer::Close();
	} catch (std::exception &) {
	}
}

void HttpQuackServer::ListenThread(HttpQuackServer *server, const string &listen_host, uint16_t listen_port) {
	D_ASSERT(server->server);
	// Socket is already bound (synchronously, in the constructor).
	// Catch everything so the listener thread never lets an exception escape — that
	// would call std::terminate and abort the host process.
	{
		lock_guard<mutex> guard(server->state_lock);
		if (server->server_state != QuackServerState::WAITING_TO_START) {
			return;
		}
		server->server_state = QuackServerState::RUNNING;
	}
	try {
		server->server->listen_after_bind();
	} catch (...) {
		server->server_state = QuackServerState::CLOSED;
	}
}

HttpQuackServer::HttpQuackServer(ClientContext &context_p, const QuackUri &uri_p, const string &token_p)
    : QuackServer(context_p, uri_p, token_p) {
	server = make_uniq<duckdb_httplib::Server>();

	auto &db_config = DBConfig::GetConfig(*context_p.db);
	Value worker_threads_val = Value::UBIGINT(QUACK_SERVER_WORKER_THREADS_DEFAULT);
	db_config.TryGetCurrentSetting("quack_server_worker_threads", worker_threads_val);
	auto worker_threads = MaxValue<idx_t>(1, worker_threads_val.GetValue<idx_t>());
	Value max_pending_requests_val = Value::UBIGINT(QUACK_SERVER_MAX_PENDING_REQUESTS_DEFAULT);
	db_config.TryGetCurrentSetting("quack_server_max_pending_requests", max_pending_requests_val);
	auto max_pending_requests = MaxValue<idx_t>(1, max_pending_requests_val.GetValue<idx_t>());
	Value payload_max_length_val = Value::UBIGINT(QUACK_SERVER_PAYLOAD_MAX_LENGTH_DEFAULT);
	db_config.TryGetCurrentSetting("quack_server_payload_max_length", payload_max_length_val);
	auto payload_max_length = MaxValue<idx_t>(1, payload_max_length_val.GetValue<idx_t>());
	Value keep_alive_max_count_val = Value::UBIGINT(QUACK_SERVER_KEEP_ALIVE_MAX_COUNT_DEFAULT);
	db_config.TryGetCurrentSetting("quack_server_keep_alive_max_count", keep_alive_max_count_val);
	auto keep_alive_max_count = MaxValue<idx_t>(1, keep_alive_max_count_val.GetValue<idx_t>());
	Value keep_alive_timeout_val = Value::UBIGINT(QUACK_SERVER_KEEP_ALIVE_TIMEOUT_DEFAULT);
	db_config.TryGetCurrentSetting("quack_server_keep_alive_timeout", keep_alive_timeout_val);
	auto keep_alive_timeout = MaxValue<idx_t>(1, keep_alive_timeout_val.GetValue<idx_t>());
	Value read_timeout_val = Value::UBIGINT(QUACK_SERVER_READ_TIMEOUT_DEFAULT);
	db_config.TryGetCurrentSetting("quack_server_read_timeout", read_timeout_val);
	auto read_timeout = MaxValue<idx_t>(1, read_timeout_val.GetValue<idx_t>());
	Value write_timeout_val = Value::UBIGINT(QUACK_SERVER_WRITE_TIMEOUT_DEFAULT);
	db_config.TryGetCurrentSetting("quack_server_write_timeout", write_timeout_val);
	auto write_timeout = MaxValue<idx_t>(1, write_timeout_val.GetValue<idx_t>());
	Value receive_buffer_val = Value::UBIGINT(QUACK_SERVER_SOCKET_BUFFER_SIZE_DEFAULT);
	db_config.TryGetCurrentSetting("quack_server_socket_receive_buffer_bytes", receive_buffer_val);
	auto receive_buffer = receive_buffer_val.GetValue<idx_t>();
	Value send_buffer_val = Value::UBIGINT(QUACK_SERVER_SOCKET_BUFFER_SIZE_DEFAULT);
	db_config.TryGetCurrentSetting("quack_server_socket_send_buffer_bytes", send_buffer_val);
	auto send_buffer = send_buffer_val.GetValue<idx_t>();

	server->new_task_queue = [worker_threads, max_pending_requests] {
		return new duckdb_httplib::ThreadPool(static_cast<size_t>(worker_threads),
		                                      static_cast<size_t>(max_pending_requests));
	};
	server->set_keep_alive_max_count(static_cast<size_t>(keep_alive_max_count));
	server->set_keep_alive_timeout(NumericCast<time_t>(keep_alive_timeout));
	server->set_read_timeout(NumericCast<time_t>(read_timeout));
	server->set_write_timeout(NumericCast<time_t>(write_timeout));
	server->set_payload_max_length(static_cast<size_t>(payload_max_length));
	server->set_socket_options([receive_buffer, send_buffer](socket_t sock) {
		if (receive_buffer > 0) {
			duckdb_httplib::detail::set_socket_opt(sock, SOL_SOCKET, SO_RCVBUF, NumericCast<int>(receive_buffer));
		}
		if (send_buffer > 0) {
			duckdb_httplib::detail::set_socket_opt(sock, SOL_SOCKET, SO_SNDBUF, NumericCast<int>(send_buffer));
		}
	});
	server->set_tcp_nodelay(true);

	server->Get("/", [=](const duckdb_httplib::Request &, duckdb_httplib::Response &res) {
		res.set_content("This is a DuckDB Quack RPC endpoint. Use ATTACH 'quack:...' to connect here.\n", "text/plain");
	});

	// TODO: this is very liberal, and there might be reasonable cases to restrict to trusted domains (note, this is
	// only relevant from within a Web browser, since other actors can just ignore the CORS convention
	server->Options("/quack", [](const duckdb_httplib::Request &, duckdb_httplib::Response &res) {
		res.set_header("Access-Control-Allow-Origin", "*");
		res.set_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
		res.set_header("Access-Control-Allow-Headers", "*");
		res.status = 204;
	});

	server->Post("/quack", [&](const duckdb_httplib::Request &, duckdb_httplib::Response &res,
	                           const duckdb_httplib::ContentReader &content_reader) {
		res.set_header("Access-Control-Allow-Origin", "*");
		MemoryStream stream;
		content_reader([&](const char *data, size_t data_length) {
			stream.WriteData((data_ptr_t)data, data_length);
			return true;
		});
		auto response = HandleMessage(stream);
		auto raw = response->RawPayload();
		if (raw) {
			// Already serialized: httplib sends the bytes with no copy. The shared_ptr keeps them alive.
			auto body_start = response->RawPayloadStart();
			auto data = const_char_ptr_cast(raw->GetData()) + body_start;
			auto size = raw->GetPosition() - body_start;
			shared_ptr<QuackMessage> owned(std::move(response));
			res.set_content_provider(size, "application/vnd.duckdb",
			                         [owned, data](size_t offset, size_t length, duckdb_httplib::DataSink &sink) {
				                         sink.write(data + offset, length);
				                         return true;
			                         });
		} else {
			response->ToMemoryStream(stream);
			res.set_content((const char *)stream.GetData(), stream.GetPosition(), "application/vnd.duckdb");
		}
	});

	if (!server->is_valid()) {
		throw IOException("Failed to instantiate DuckDB server at %s / %s", uri_p.Uri(), uri_p.Http());
	}

	bool success;
	if (uri_p.Port() == 0) {
		int actual_port = server->bind_to_any_port(uri_p.Host());
		success = actual_port >= 0;
		if (success) {
			auto bound_port = NumericCast<uint16_t>(actual_port);
			uri = QuackUri(uri_p, bound_port);
		}
	} else {
		success = server->bind_to_port(uri_p.Host(), uri_p.Port());
	}
	if (!success) {
		throw IOException("Failed to bind DuckDB Quack RPC server to %s (address in use, permission denied, "
		                  "or invalid host/port)",
		                  uri_p.Http());
	}

	server_state = QuackServerState::WAITING_TO_START;
	listen_threads.emplace_back(ListenThread, this, uri.Host(), uri.Port());
}

} // namespace duckdb
