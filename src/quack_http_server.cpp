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
	if (is_running) {
		server->stop();
		is_running = false;
	}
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

void HttpQuackServer::ListenThread(HttpQuackServer *server, const string &listen_host, int listen_port) {
	D_ASSERT(server->server);
	// Ports 1 and 65535 are both valid — the privileged-port rule is a bind()
	// policy, not a range limit (and does not apply on every platform).
	D_ASSERT(listen_port >= 1 && listen_port <= 65535);
	// Socket is already bound (synchronously, in the constructor).
	// Catch everything so the listener thread never lets an exception escape — that
	// would call std::terminate and abort the host process.
	try {
		server->server->listen_after_bind();
	} catch (...) {
		server->is_running = false;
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
	Value read_timeout_val = Value::UBIGINT(QUACK_SERVER_READ_TIMEOUT_DEFAULT);
	db_config.TryGetCurrentSetting("quack_server_read_timeout", read_timeout_val);
	auto read_timeout = MaxValue<idx_t>(1, read_timeout_val.GetValue<idx_t>());
	Value write_timeout_val = Value::UBIGINT(QUACK_SERVER_WRITE_TIMEOUT_DEFAULT);
	db_config.TryGetCurrentSetting("quack_server_write_timeout", write_timeout_val);
	auto write_timeout = MaxValue<idx_t>(1, write_timeout_val.GetValue<idx_t>());

	// cpp-httplib assigns one task to each accepted connection, including its
	// keep-alive lifetime. Bound both the worker count and queued connections so
	// overload sheds work instead of growing threads or an unbounded queue.
	server->new_task_queue = [worker_threads, max_pending_requests] {
		return new duckdb_httplib::ThreadPool(static_cast<size_t>(worker_threads),
		                                      static_cast<size_t>(max_pending_requests));
	};
	server->set_keep_alive_max_count(128);
	server->set_keep_alive_timeout(10);
	server->set_read_timeout(NumericCast<time_t>(read_timeout));
	server->set_write_timeout(NumericCast<time_t>(write_timeout));
	server->set_payload_max_length(static_cast<size_t>(payload_max_length));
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
		response->ToMemoryStream(stream);
		res.set_content((const char *)stream.GetData(), stream.GetPosition(), "application/vnd.duckdb");
	});

	if (!server->is_valid()) {
		throw IOException("Failed to instantiate DuckDB server at %s / %s", uri_p.Uri(), uri_p.Http());
	}
	is_running = true;

	// Bind synchronously here so that bind() failures (e.g. EADDRINUSE)
	// propagate to the caller of quack_serve()
	if (!server->bind_to_port(uri_p.Host(), uri_p.Port())) {
		throw IOException("Failed to bind DuckDB Quack RPC server to %s (address in use, permission denied, "
		                  "or invalid host/port)",
		                  uri_p.Http());
	}

	listen_threads.push_back(std::thread(ListenThread, this, uri_p.Host(), uri_p.Port()));
}

} // namespace duckdb
