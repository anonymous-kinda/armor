<#
.SYNOPSIS
    Manages schedule configuration and time calculations for regional report generation.
.DESCRIPTION
    Handles regional schedule definitions and provides methods to determine when
    report generation should occur, accounting for timezone differences between
    script execution location and target region.
.NOTES
    Times are always calculated relative to script execution timezone.
    TimeZoneOffset represents hours from script timezone to target region.
#>
class RegionSchedule {
    # Schedule configuration
    [DayOfWeek]$Day
    [int]$Hour
    [int]$TimeZoneOffset
    [string]$Region

    # Constructor for new schedule
    RegionSchedule([string]$region, [DayOfWeek]$day, [int]$hour, [int]$timeZoneOffset) {
        if ([string]::IsNullOrWhiteSpace($region)) {
            throw "Region cannot be null or empty"
        }

        $this.Region = $region
        $this.Day = $day
        $this.Hour = $hour
        $this.TimeZoneOffset = $timeZoneOffset

        Write-Log -Message "QReport Schedule for $region - Day: $day, Hour: $hour, Offset: $timeZoneOffset"
    }

    # Constructor for deserialization
    RegionSchedule() { }

    # Determines if report generation is due based on current time
    [bool] IsReportDue([DateTime]$executionTime, [DateTime]$lastGenerated) {
        try {
            # Use Eastern Time zone and handle DST correction
            $easternTimeZone = [TimeZoneInfo]::FindSystemTimeZoneById("Eastern Standard Time")
            $localTimeZone = [TimeZoneInfo]::Local

            # Convert local to Eastern Time
            $executionTimeInEast = [TimeZoneInfo]::ConvertTime($executionTime, $localTimeZone, $easternTimeZone)

            # Check if Eastern is currently in DST and adjust offset accordingly
            $isDst = $easternTimeZone.IsDaylightSavingTime($executionTimeInEast)
            $dstAdjustment = if ($isDst) { -1 } else { 0 }  # Subtract 1 hour during EDT

            # Apply configured offset with DST correction
            # The offset in XML is from EST (not EDT), so if Eastern is in DST, we need to adjust
            $regionTime = $executionTimeInEast.AddHours($this.TimeZoneOffset + $dstAdjustment)

            Write-Log -Message "$($this.Region): Eastern is in DST: $isDst, DST Adjustment: $dstAdjustment hours" -Level DEBUG

            # If never generated, check if we're on or past scheduled time
            if ($lastGenerated -eq [DateTime]::MinValue) {
                $isDue = ($regionTime.DayOfWeek -eq $this.Day -and
                    $regionTime.Hour -ge $this.Hour)

                Write-Log -Message "$($this.Region): First run check - IsDue: $isDue (Region time: $regionTime, Local time: $executionTime)"

                return $isDue
            }

            # Convert last generation time from local to Eastern, then to region time with DST adjustment
            $lastGeneratedInEast = [TimeZoneInfo]::ConvertTime($lastGenerated, $localTimeZone, $easternTimeZone)
            $lastIsDst = $easternTimeZone.IsDaylightSavingTime($lastGeneratedInEast)
            $lastDstAdjustment = if ($lastIsDst) { -1 } else { 0 }
            $lastRegionTime = $lastGeneratedInEast.AddHours($this.TimeZoneOffset + $lastDstAdjustment)

            # Calculate next scheduled time from last region generation time
            $nextScheduled = $this.GetNextScheduledTime($lastRegionTime)

            # Check if current region time is past next scheduled time
            $isDue = $regionTime -ge $nextScheduled

            Write-Log -Message "$($this.Region): Last generated: $lastRegionTime, Next scheduled: $nextScheduled, Current region: $regionTime, IsDue: $isDue"

            return $isDue
        } catch {
            Write-Log -Message "Error checking report schedule for $($this.Region): $($_.Exception.Message)"
            throw
        }
    }

    # Calculates the next scheduled report time from a given baseline
    [DateTime] GetNextScheduledTime([DateTime]$fromTime) {
        try {
            # If fromTime is MinValue (from null $lastGenerated), use properly timezone-adjusted current time
            if ($fromTime -eq [DateTime]::MinValue) {
                # First get current time in Eastern Time
                $easternTimeZone = [TimeZoneInfo]::FindSystemTimeZoneById("Eastern Standard Time")
                $currentLocalTime = Get-Date
                $currentEasternTime = [TimeZoneInfo]::ConvertTime($currentLocalTime, [TimeZoneInfo]::Local, $easternTimeZone)

                # Check if Eastern is currently in DST and adjust offset accordingly
                $isDst = $easternTimeZone.IsDaylightSavingTime($currentEasternTime)
                $dstAdjustment = if ($isDst) { -1 } else { 0 }  # Subtract 1 hour during EDT

                # Apply configured offset with DST correction
                $fromTime = $currentEasternTime.AddHours($this.TimeZoneOffset + $dstAdjustment)
                Write-Log -Message "$($this.Region): Using calculated region time for first run: $fromTime (Eastern: $currentEasternTime, DST: $isDst)" -Level DEBUG
            }

            # Calculate days until next scheduled day
            $currentDay = [int]$fromTime.DayOfWeek
            $targetDay = [int]$this.Day
            $daysToAdd = ($targetDay - $currentDay + 7) % 7

            # If we're on the right day but before the hour, don't add days
            if ($daysToAdd -eq 0 -and $fromTime.Hour -lt $this.Hour) {
                $nextTime = $fromTime.Date.AddHours($this.Hour)
            }
            # If we're on the right day but past the hour, add 7 days
            elseif ($daysToAdd -eq 0) {
                $nextTime = $fromTime.Date.AddDays(7).AddHours($this.Hour)
            }
            # Otherwise add the calculated days
            else {
                $nextTime = $fromTime.Date.AddDays($daysToAdd).AddHours($this.Hour)
            }

            Write-Log -Message "$($this.Region): Calculated next schedule time: $nextTime from baseline: $fromTime"

            return $nextTime
        } catch {
            Write-Log -Message "Error calculating next schedule time for $($this.Region): $($_.Exception.Message)"
            throw
        }
    }

    # String representation for logging
    [string] ToString() {
        return "$($this.Region) Schedule - Day: $($this.Day), Hour: $($this.Hour), Offset: $($this.TimeZoneOffset)"
    }
}