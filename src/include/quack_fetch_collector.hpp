//===----------------------------------------------------------------------===//
//                         DuckDB
//
// quack_fetch_collector.hpp
//
//
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/atomic.hpp"
#include "duckdb/common/chrono.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/serializer/memory_stream.hpp"

#include "quack_claim_buffer.hpp"

#include <condition_variable>

namespace duckdb {

class ClientContext;
class PhysicalOperator;
struct PreparedStatementData;

//! One sealed FETCH_RESPONSE chunk blob. The serve path writes its header, with the client-visible
//! index, directly before the blob.
struct QuackFetchPayload {
	unique_ptr<MemoryStream> payload;
	//! The end of the blob. The blob starts at QUACK_PAYLOAD_HEADER_BYTES.
	idx_t payload_size = 0;
	idx_t chunk_count = 0;
	//! The rows in the batch. The PREPARE inline drain counts them.
	idx_t rows = 0;
};
using QuackFetchPayloadBuffer = QuackClaimBuffer<QuackFetchPayload>;

//! Server state for one client-facing result. The fetch collector fills the claim buffer with sealed
//! payloads, out of order and under a byte limit. The FETCH handlers drain it.
struct QuackResultStream {
	QuackResultStream(idx_t result_max_bytes_p, idx_t execution_timeout_seconds_p, idx_t result_lease_seconds_p)
	    : result_max_bytes(result_max_bytes_p), execution_timeout_seconds(execution_timeout_seconds_p),
	      result_lease_seconds(result_lease_seconds_p), started_at_us(SteadyNowMicros()),
	      last_activity_at_us(started_at_us) {
	}

	//! Account the bytes emitted by each serialized DataChunk. This is deliberately on the producer
	//! path: a result that spans many FETCHes cannot evade the limit by keeping individual batches small.
	bool TryAccountSerializedBytes(idx_t bytes);
	//! PREPARE and every valid FETCH renew this result lease. It is intentionally unrelated to socket
	//! keep-alives and to the connection heartbeat lease.
	void Touch();
	bool ExecutionExpired() const;
	bool LeaseExpired() const;

	QuackFetchPayloadBuffer buffer;

	void SignalBound(vector<LogicalType> types_p, vector<string> names_p) {
		{
			lock_guard<mutex> guard(bind_lock);
			types = std::move(types_p);
			names = std::move(names_p);
			bound = true;
		}
		bind_cv.notify_all();
	}

	//! A scan of this statement registered a client data stream. The statement gives no row until the
	//! client sends its batches, so PREPARE answers now.
	void SignalClientDataPending() {
		{
			lock_guard<mutex> guard(bind_lock);
			client_data_pending = true;
		}
		bind_cv.notify_all();
	}

	//! true = the query is planned, or it waits for client data. false = it failed first. The buffer
	//! then holds the error.
	bool WaitBound() {
		unique_lock<mutex> guard(bind_lock);
		while (!bound && !client_data_pending && !buffer.HasError() && !buffer.Exhausted()) {
			bind_cv.wait_for(guard, std::chrono::milliseconds(50));
		}
		return bound || client_data_pending;
	}

	bool Bound() {
		lock_guard<mutex> guard(bind_lock);
		return bound;
	}

	vector<LogicalType> types;
	vector<string> names;
	bool client_data_pending = false;
	//! The dense batches PREPARE consumed inline. FETCH subtracts this, so the client-facing indices
	//! stay dense from 1. PREPARE writes it before the first FETCH arrives.
	idx_t prepare_batches = 0;
	//! The dense batches the producer emitted. The terminal response carries it, so a short stream
	//! fails instead of truncating.
	optional_idx announced_total;
	//! Result lifecycle limits are captured at PREPARE, so one result has one stable budget even if
	//! a global setting changes while it is being fetched.
	const idx_t result_max_bytes;
	const idx_t execution_timeout_seconds;
	const idx_t result_lease_seconds;
	atomic<idx_t> serialized_bytes {0};
	const int64_t started_at_us;
	atomic<int64_t> last_activity_at_us;

	//! A payload the stream keeps, header written, so a re-serve sends the same bytes again.
	struct RetainedPayload {
		shared_ptr<MemoryStream> payload;
		//! Where the wire body starts in the payload buffer.
		idx_t body_start = 0;
		idx_t rows = 0;
	};

	//! Kept until the client acks them, so a transport retry gets the SAME batch again. The client's
	//! read-ahead window bounds this map. With `retain_all` an ack releases nothing, and the map
	//! grows to the size of the result.
	mutex serve_lock;
	std::map<idx_t, RetainedPayload> served;
	//! Set while a result cache pins this stream. Guarded by serve_lock.
	bool retain_all = false;
	//! Rows in `served`. Guarded by serve_lock.
	idx_t retained_rows = 0;

	//! Keep every payload from now on. An ack then releases nothing.
	void RetainAll() {
		lock_guard<mutex> guard(serve_lock);
		retain_all = true;
	}

	//! Add a payload that the PREPARE inline drain served, outside the FETCH handler.
	void Retain(idx_t dense_index, shared_ptr<MemoryStream> payload, idx_t body_start, idx_t rows) {
		lock_guard<mutex> guard(serve_lock);
		if (!served.emplace(dense_index, RetainedPayload {std::move(payload), body_start, rows}).second) {
			return;
		}
		retained_rows += rows;
	}

	idx_t RetainedRows() {
		lock_guard<mutex> guard(serve_lock);
		return retained_rows;
	}

	//! Stop retaining and drop what is held. The result grew past the cache limit.
	void DropRetention() {
		lock_guard<mutex> guard(serve_lock);
		retain_all = false;
		served.clear();
		retained_rows = 0;
	}

private:
	static int64_t SteadyNowMicros();
	static bool ElapsedAtLeastSeconds(int64_t since_us, idx_t seconds);
	mutex bind_lock;
	std::condition_variable bind_cv;
	bool bound = false;
};

//! Installed in ClientConfig::get_result_collector, so the query runs in parallel into `stream`.
unique_ptr<PhysicalOperator> MakeQuackFetchCollector(ClientContext &context, PreparedStatementData &data,
                                                     shared_ptr<QuackResultStream> stream);

} // namespace duckdb
