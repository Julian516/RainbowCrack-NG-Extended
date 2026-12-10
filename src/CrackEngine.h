/*
   RainbowCrack - a general propose implementation of Philippe Oechslin's faster time-memory trade-off technique.

   Copyright (C) Zhu Shuanglei <shuanglei@hotmail.com>
*/

#ifndef _CRACKENGINE_H
#define _CRACKENGINE_H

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