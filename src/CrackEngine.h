/*
   RainbowCrack - a general propose implementation of Philippe Oechslin's faster time-memory trade-off technique.

   Copyright (C) Zhu Shuanglei <shuanglei@hotmail.com>
*/

#ifndef _CRACKENGINE_H
#define _CRACKENGINE_H

#include <atomic>
#include <cstdint>
#include <memory>
#include <vector>
#include "Public.h"
#include "HashSet.h"
#include "ChainWalkContext.h"
#include "MemoryPool.h"
#include "ChainWalkSet.h"

class CCrackEngine
{
public:
	explicit CCrackEngine(std::uint64_t memoryLimit = 0, int nThreads = 1);
	virtual ~CCrackEngine();

	// Cooperative SIGINT/SIGTERM stop. The signal handler stores the signal
	// number; worker loops and the table loop poll it with relaxed loads, so
	// a long lookup can stop cleanly instead of dying mid-table.
	static void RequestStop(int signal) { stopSignal().store(signal, std::memory_order_relaxed); }
	static int StopSignal() { return stopSignal().load(std::memory_order_relaxed); }
	static void ClearStop() { stopSignal().store(0, std::memory_order_relaxed); }

private:
	// One chain walk cache per worker. Allocated once in Run() and reused for
	// the whole run, so cached walks still survive across tables. With one
	// worker this is exactly the old single m_cws.
	std::vector<std::unique_ptr<CChainWalkSet>> m_vCws;
	int m_nThreads = 1;
	int m_nWorkers = 1;
	int m_peakLookupWorkers = 0;

	std::uint64_t m_alarmHashes = 0, m_tableValidationHashes = 0;
	std::uint64_t m_memoryLimit;
	// Statistics
	float m_fTotalDiskAccessTime;
	float m_fTotalCryptanalysisTime;
	std::uint64_t m_nTotalChainWalkStep;
	std::uint64_t m_nTotalFalseAlarm;
	std::uint64_t m_nTotalChainWalkStepDueToFalseAlarm;

private:
	void ResetStatistics();
	int BinarySearch(RainbowChain* pChain, int nRainbowChainCount, uint64 nIndex);
	void GetChainIndexRangeWithSameEndpoint(RainbowChain* pChain,
		int nRainbowChainCount,
		int nChainIndex,
		int& nChainIndexFrom,
		int& nChainIndexTo);
	bool CheckAlarm(RainbowChain* pChain, int nGuessedPos, unsigned char* pHash,
		string& sPlain, string& sBinary);
	void SearchTableChunk(RainbowChain* pChain, int nRainbowChainLen, int nRainbowChainCount, CHashSet& hs);
	bool SearchRainbowTable(string sPathName, CHashSet& hs);

	static std::atomic<int>& stopSignal()
	{
		static std::atomic<int> signal{0};
		return signal;
	}

public:
	int peakLookupWorkers() const { return m_peakLookupWorkers; }
	std::uint64_t alarmHashes() const { return m_alarmHashes; }
	std::uint64_t tableValidationHashes() const { return m_tableValidationHashes; }
	bool Run(vector<string> vPathName, CHashSet& hs);
	float GetStatTotalDiskAccessTime();
	float GetStatTotalCryptanalysisTime();
	std::uint64_t GetStatTotalChainWalkStep();
	std::uint64_t GetStatTotalFalseAlarm();
	std::uint64_t GetStatTotalChainWalkStepDueToFalseAlarm();
};

#endif