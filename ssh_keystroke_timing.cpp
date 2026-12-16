#include <iostream>
#include <vector>
#include <iomanip>
#include <algorithm>
#include <fstream>
#include <numeric>

using namespace std;

// Calculate intervals between packets
vector<int> getIntervals(const vector<int>& packets)
{
    vector<int> intervals;

    for (size_t i = 1; i < packets.size(); i++)
    {
        intervals.push_back(packets[i] - packets[i - 1]);
    }

    return intervals;
}

// Simulate unprotected transmission
vector<int> unprotectedTransmission(
    const vector<int>& keystrokes)
{
    return keystrokes;
}

// Simulate fixed-rate protected transmission
vector<int> protectedTransmission(
    int duration, int interval)
{
    vector<int> packets;

    for (int time = 0; time <= duration; time += interval)
    {
        packets.push_back(time);
    }

    return packets;
}

// Display packet timing statistics
void printResults(const vector<int>& packets)
{
    vector<int> intervals = getIntervals(packets);

    cout << "Packet timestamps (ms): ";

    for (int time : packets)
        cout << time << " ";

    cout << "\n\nPacket intervals (ms): ";

    for (int interval : intervals)
        cout << interval << " ";

    cout << endl;

    if (intervals.empty())
        return;

    int minimum = *min_element(
        intervals.begin(), intervals.end());

    int maximum = *max_element(
        intervals.begin(), intervals.end());

    double average = accumulate(
        intervals.begin(), intervals.end(), 0.0)
        / intervals.size();

    cout << fixed << setprecision(2);

    cout << "\nTotal packets: " << packets.size();
    cout << "\nMinimum interval: " << minimum << " ms";
    cout << "\nMaximum interval: " << maximum << " ms";
    cout << "\nAverage interval: " << average << " ms";
    cout << "\nTiming variation: "
        << maximum - minimum << " ms\n";
}

// Export packet timestamps for Excel charts
void exportCSV(const vector<int>& unprotected,
    const vector<int>& protectedPackets)
{
    ofstream file("ssh_timing_results.csv");

    if (!file)
    {
        cout << "Could not create CSV file.\n";
        return;
    }

    file << "Time,Unprotected,Protected\n";

    for (int time = 0; time <= 600; time += 10)
    {
        bool normalPacket = find(
            unprotected.begin(),
            unprotected.end(),
            time) != unprotected.end();

        bool protectedPacket = find(
            protectedPackets.begin(),
            protectedPackets.end(),
            time) != protectedPackets.end();

        file << time << ","
            << normalPacket << ","
            << protectedPacket << "\n";
    }

    file.close();
}


void analyzeObservedTraffic(const vector<int>& packets,
    bool isProtected)
{
    cout << "\n====================================\n";
    cout << " OBSERVER ANALYSIS\n";
    cout << "====================================\n";

    if (packets.size() < 2)
    {
        cout << "Not enough packets to analyze.\n";
        return;
    }

    vector<int> intervals = getIntervals(packets);

    int minimum = *min_element(
        intervals.begin(), intervals.end());

    int maximum = *max_element(
        intervals.begin(), intervals.end());

    int duration = packets.back() - packets.front();

    double average = accumulate(
        intervals.begin(), intervals.end(), 0.0)
        / intervals.size();

    cout << fixed << setprecision(2);

    cout << "Observed packets: "
        << packets.size() << endl;

    cout << "Observed duration: "
        << duration << " ms\n";

    cout << "Average packet interval: "
        << average << " ms\n";

    cout << "Timing variation: "
        << maximum - minimum << " ms\n";

    if (!isProtected)
    {
        cout << "\nINFORMATION REVEALED:\n";

        // Assumption: one packet per synthetic keystroke
        cout << "Estimated keystrokes: "
            << packets.size() << endl;

        cout << "Estimated typing duration: "
            << duration << " ms\n";

        cout << "Estimated keystroke intervals: ";

        for (int interval : intervals)
            cout << interval << " ";

        cout << "ms\n";

        cout << "Shortest pause: "
            << minimum << " ms\n";

        cout << "Longest pause: "
            << maximum << " ms\n";

        if (average > 0)
        {
            cout << "Estimated typing rate: "
                << 1000.0 / average
                << " keystrokes/second\n";
        }

        cout << "\nTyping rhythm is exposed.\n";
        cout << "Actual characters remain unknown.\n";
    }
    else
    {
        cout << "\nINFORMATION OBSCURED:\n";
        cout << "Real keystroke count: UNKNOWN\n";
        cout << "Real typing duration: UNKNOWN\n";
        cout << "Real keystroke intervals: UNKNOWN\n";
        cout << "Real typing speed: UNKNOWN\n";
        cout << "Actual characters: UNKNOWN\n";

        cout << "\nReal and dummy packets cannot be\n";
        cout << "distinguished by timing in this model.\n";
    }
}



int main()
{
    // Synthetic keystroke timestamps in milliseconds
    vector<int> keystrokes = {
        0, 100, 270, 350, 560
    };

    const int duration = 600;
    const int fixedInterval = 20;

    vector<int> unprotected =
        unprotectedTransmission(keystrokes);

    vector<int> protectedPackets =
        protectedTransmission(duration, fixedInterval);

    cout << "====================================\n";
    cout << " SSH KEYSTROKE TIMING SIMULATION\n";
    cout << "====================================\n";

    cout << "\nUNPROTECTED TRANSMISSION\n";
    cout << "------------------------------------\n";

    printResults(unprotected);

    cout << "\nPROTECTED TRANSMISSION\n";
    cout << "------------------------------------\n";

    printResults(protectedPackets);

    exportCSV(unprotected, protectedPackets);

    cout << "\n====================================\n";
    cout << "CONCLUSION\n";
    cout << "====================================\n";

    cout << "Unprotected packets reveal irregular timing.\n";
    cout << "Protected packets follow a fixed schedule.\n";
    cout << "Individual typing intervals are less visible.\n";

    cout << "\nResults saved to ssh_timing_results.csv\n";

    cout << "\nANALYZING UNPROTECTED CONNECTION\n";
    analyzeObservedTraffic(unprotected, false);

    cout << "\nANALYZING PROTECTED CONNECTION\n";
    analyzeObservedTraffic(protectedPackets, true);

    system("Pause");
    return 0;
}
